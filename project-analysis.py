#!/usr/bin/env python3
"""Analyze a directory or registered project. Print findings as JSON by default."""
import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
from datetime import datetime
from importlib import import_module
from pathlib import Path

from crutils import (MAX_CHARS_PER_PART, PARTITION_THRESHOLD, atomic_write_text,
                     cleanup_findings_md, greedy_partition, load_seen, mask_structure,
                     registry_path)
from panalysis.context import DEFAULT_TOTAL_CAP, load_intent_context, load_sunset_projects
from panalysis.dedup import filter_seen, register_seen, save_project_seen
from panalysis.engine import (IncompleteAnalysis, analyze_glm, split_verdicts,
                              verification_note, verify_logic)
from panalysis.filters import apply_antinoise_filter
from panalysis.routing import (append_analysis_findings_md, append_ideas_md,
                               write_architecture_audit)
from review_config import INTEGRATED, REGISTRY, STATE_DIR, WIKI_PROJECTS
from runstate import partition_sig

crm = import_module("code-review-multi")
SEEN_PATH = STATE_DIR / ".project-analysis-seen.json"
RUN_DIR = STATE_DIR / "state"
DATE = datetime.now().strftime("%Y-%m-%d")
SEEN_TTL_DAYS = 30
RATE_WAIT_MAX_SEC = 900


def _run_path(name: str) -> Path:
    safe = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name)
    return RUN_DIR / f".project-analysis-run-{safe}.json"


def load_run_state(name: str, sig: str) -> dict | None:
    """Only reuse checkpoints matching the current file set and partition size."""
    p = _run_path(name)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("sig") != sig:
        print("Source has changed, restarting analysis", file=sys.stderr)
        return None
    parts = data.get("done_parts")
    rows = data.get("findings")
    if (not isinstance(parts, list) or any(type(i) is not int or i < 1 for i in parts)
            or not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows)):
        print("Invalid checkpoint, restarting analysis", file=sys.stderr)
        return None
    return {"done_parts": parts, "findings": mask_structure(rows)}


def save_run_state(name: str, sig: str, done_parts: list, findings: list,
                   incomplete: dict | None = None) -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    data = {"sig": sig, "date": DATE, "done_parts": done_parts, "findings": findings}
    if incomplete is not None:
        data["incomplete"] = incomplete
    atomic_write_text(_run_path(name), json.dumps(mask_structure(data), ensure_ascii=False, indent=2))


def clear_run_state(name: str) -> None:
    _run_path(name).unlink(missing_ok=True)


def _target(target: str) -> tuple[str, Path, dict]:
    """Prefer explicit local directories in standalone mode."""
    local = Path(target).expanduser()
    if not INTEGRATED and local.is_dir():
        path = local.resolve()
        return path.name or "project", path, {}
    if not REGISTRY.is_file():
        raise ValueError("expected a project directory or a configured registry")
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    if not isinstance(registry, dict) or not isinstance(registry.get("projects"), dict):
        raise ValueError("registry must contain a projects object")
    meta = registry["projects"].get(target)
    if not isinstance(meta, dict) or not isinstance(meta.get("path"), str) or not meta["path"]:
        raise ValueError("unknown project or missing registry path")
    if not INTEGRATED and (target in {".", ".."} or any(ch in target for ch in "/\\:")):
        raise ValueError("registry names must be single directory names")
    path = registry_path(meta["path"])
    if not path.is_dir():
        raise ValueError("registered directory does not exist")
    return target, path, registry


def _analyze_part(part, intent, label, sunset, path, name):
    """Retry once when the provider gives a short, explicit wait time."""
    try:
        return analyze_glm(part, intent, label, sunset, project_dir=path, project_name=name)
    except crm.RateLimited as exc:
        wait = exc.retry_after or 0
        if not 0 < wait <= RATE_WAIT_MAX_SEC:
            raise
        print(f"Rate limit, retrying in {int(wait) + 5}s", file=sys.stderr)
        time.sleep(wait + 5)
        return analyze_glm(part, intent, label, sunset, project_dir=path, project_name=name)


def _write_results(path, name, findings, meta):
    output = "artifact" if meta.get("review_output") == "artifact" else "findings"
    if output != "artifact" and INTEGRATED:
        cleanup_findings_md(path)
    kept = append_analysis_findings_md(path, name, findings, DATE, output)
    if output == "artifact" and kept:
        for row in kept:
            print(json.dumps(mask_structure(row), ensure_ascii=False), file=sys.stderr)
    append_ideas_md(path, name, [f for f in findings if f.get("dimension") == "feature"], DATE)
    page = write_architecture_audit(WIKI_PROJECTS, name, findings, summary="", date=DATE)
    if page:
        print(f"Architecture audit -> {page}", file=sys.stderr)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Project directory or name from the project registry")
    parser.add_argument("--write", action="store_true",
                        help="Update project Markdown journals, architecture notes and deduplication history")
    parser.add_argument("--no-verify", action="store_true",
                        help="Skip the extra request per logic finding")
    parser.add_argument("--resume", action="store_true",
                        help="Reuse completed parts of an interrupted analysis")
    args = parser.parse_args(argv)
    try:
        name, path, registry = _target(args.target)
    except (OSError, ValueError) as exc:
        print(f"Cannot open project: {exc}", file=sys.stderr)
        return 1
    write = args.write or INTEGRATED
    # Standalone paths can share a basename across unrelated workspaces.
    run_name = name
    if not INTEGRATED:
        identity = hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16]
        run_name = f"{name[:80]}-{identity}"
    sunset = name in load_sunset_projects(registry)
    try:
        files = crm.collect_files(path)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Cannot read project sources ({type(exc).__name__})", file=sys.stderr)
        return 1
    if not files:
        print(f"[{name}] no production files", file=sys.stderr)
        if not INTEGRATED:
            print('{"findings": [], "complete": true}')
        return 0

    # Stable allocation keeps checkpoints usable as journals change between runs.
    intent_budget = min(DEFAULT_TOTAL_CAP, MAX_CHARS_PER_PART // 4)
    intent = load_intent_context(path, name, total_cap=intent_budget)
    code_budget = MAX_CHARS_PER_PART - intent_budget
    total = sum(len(c) for _, c in files)
    parts = [files]
    if total > PARTITION_THRESHOLD - intent_budget:
        parts = greedy_partition(files, code_budget)

    sig = partition_sig(files, code_budget)
    state = load_run_state(run_name, sig) if args.resume else None
    all_findings = list(state["findings"]) if state else []
    done_parts = set(state["done_parts"]) if state else set()
    for i, part in enumerate(parts, 1):
        if i in done_parts:
            continue
        label = f"{name} part {i}/{len(parts)}"
        print(f"Analyzing {label}, {len(part)} files", file=sys.stderr)
        try:
            parsed = _analyze_part(part, intent, label, sunset, path, name)
        except (crm.RateLimited, OSError, ValueError) as exc:
            diagnostic = None
            if isinstance(exc, IncompleteAnalysis):
                diagnostic = {"part": i, **exc.diagnostic}
                detail = str(exc)
            elif isinstance(exc, urllib.error.HTTPError):
                detail = f"HTTP {exc.code}"
            elif isinstance(exc, ValueError):
                detail = "check the model endpoint, model name and JSON response"
            else:
                detail = type(exc).__name__
            save_run_state(run_name, sig, sorted(done_parts), all_findings, diagnostic)
            print(f"Stopped on {label} ({detail}). Rerun with --resume.", file=sys.stderr)
            return 2 if isinstance(exc, crm.RateLimited) else 1
        all_findings.extend(mask_structure(parsed["findings"]))
        done_parts.add(i)
        save_run_state(run_name, sig, sorted(done_parts), all_findings)

    findings = apply_antinoise_filter(all_findings, sunset)
    seen = load_seen(SEEN_PATH) if write else {}
    now = time.time()
    new = filter_seen(findings, seen, now=now, project=run_name, ttl_days=SEEN_TTL_DAYS)
    pending = []
    logic = [f for f in new if f.get("dimension") in ("logic", "correctness")]
    if args.no_verify and not INTEGRATED:
        for f in logic:
            f["verification"] = "unverified"
    elif logic and not args.no_verify:
        print(f"Checking logic ({verification_note()})", file=sys.stderr)
        verdicts = verify_logic(logic, sources=dict(files))
        confirmed, rejected, pending = split_verdicts(logic, verdicts)
        confirmed_ids = {id(f) for f in confirmed}
        if rejected and write:
            register_seen(rejected, seen, run_name, now)
            save_project_seen(SEEN_PATH, seen, run_name, now, SEEN_TTL_DAYS)
        new = [f for f in new
               if f.get("dimension") not in ("logic", "correctness") or id(f) in confirmed_ids]

    if write:
        _write_results(path, name, new, registry.get("projects", {}).get(name, {}))
        register_seen(new, seen, run_name, now)
        save_project_seen(SEEN_PATH, seen, run_name, now, SEEN_TTL_DAYS)
    if not INTEGRATED:
        print(json.dumps({"findings": new, "complete": not pending}, ensure_ascii=False))
    else:
        counts = {}
        for row in new:
            dim = row.get("dimension")
            counts[dim] = counts.get(dim, 0) + 1
        print(f"[{name}] new findings: {counts}", file=sys.stderr)

    if pending:
        save_run_state(run_name, sig, sorted(done_parts), all_findings)
        print(f"{len(pending)} verdicts pending. Rerun with --resume.", file=sys.stderr)
        return 2
    clear_run_state(run_name)
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    sys.exit(main())
