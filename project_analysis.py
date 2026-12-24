#!/usr/bin/env python3
"""Analyze a directory or registered project. Print findings as JSON by default."""
import coverage_manifest
import uuid
import review_config as config
from review_runtime import StatePaths, current
from panalysis import context, engine
from crutils import finding_hash, project_root_hash, _state_rmw_lock, existing_finding_hashes
from panalysis.routing import audit_path, known_ideas, duplicate_idea
import json
import re
import sys
import time
import urllib.error
from datetime import datetime
from pathlib import Path

from crutils import (MAX_CHARS_PER_PART, PARTITION_THRESHOLD, atomic_write_text,
                     cleanup_findings_md, greedy_partition, load_seen, mask_structure)
from panalysis.context import DEFAULT_TOTAL_CAP, load_intent_context, load_sunset_projects
from panalysis.dedup import filter_seen, register_seen, save_project_seen
from panalysis.engine import (IncompleteAnalysis, analyze_glm, split_verdicts,
                              verification_note, verify_logic)
from panalysis.filters import apply_antinoise_filter
from panalysis.routing import (append_analysis_findings_md, append_ideas_md,
                               write_architecture_audit)
from review_config import INTEGRATED, REGISTRY, STATE_DIR, WIKI_PROJECTS
from review_inputs import read_projects, strict_json
from runstate import partition_sig

import review_core as crm
SEEN_PATH = STATE_DIR / ".project-analysis-seen.json"
RUN_DIR = STATE_DIR / "state"
DATE = datetime.now().strftime("%Y-%m-%d")
SEEN_TTL_DAYS = 30
RATE_WAIT_MAX_SEC = 900


def runtime_paths(runtime):
    return dict(REGISTRY=runtime.registry, RUN_DIR=runtime.home / "state", WIKI_PROJECTS=runtime.home / "wiki",
                SEEN_PATH=runtime.home / ".project-analysis-seen.json")


state_paths = StatePaths(globals(), runtime_paths)


def _run_path(name: str) -> Path:
    safe = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name)
    return state_paths.RUN_DIR / f".project-analysis-run-{safe}.json"


def load_run_state(name: str, sig: str, count=None) -> dict | None:
    """Only reuse checkpoints matching the current file set and partition size."""
    p = _run_path(name)
    if p.is_symlink():
        raise ValueError("Invalid checkpoint link")
    try:
        data = strict_json(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        print("Incompatible checkpoint schema, restarting analysis", file=sys.stderr)
        return None
    if data.get("sig") != sig:
        print("Source has changed, restarting analysis", file=sys.stderr)
        return None
    parts = data.get("done_parts")
    rows = data.get("findings")
    if (not isinstance(parts, list) or any(type(i) is not int or i < 1 for i in parts)
            or not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows)):
        print("Invalid checkpoint, restarting analysis", file=sys.stderr)
        return None
    try:
        if len(set(parts)) != len(parts) or (count is not None and any(i > count for i in parts)):
            raise ValueError()
        engine._complete_response(json.dumps({"findings": rows}), "stop")
        for key, verdict in data.get("verdicts", {}).items():
            if not isinstance(verdict, dict) or type(verdict.get("real")) is not bool or not verdict.get("reason"):
                raise ValueError()
        for key, answer in data.get("answers", {}).items():
            if (int(key) not in parts or not isinstance(answer.get("summary"), str)
                    or not isinstance(answer.get("requirements"), list)):
                raise ValueError()
            engine._complete_response(json.dumps({"findings": answer.get("findings")}), "stop")
        if not all(isinstance(t, str) for t in data.get("summaries", [])):
            raise ValueError()
    except (ValueError, AttributeError, TypeError):
        print("Invalid checkpoint, restarting analysis", file=sys.stderr)
        return None
    return mask_structure(data)


def save_run_state(name: str, sig: str, done_parts: list, findings: list,
                   incomplete: dict | None = None, **extra) -> None:
    state_paths.RUN_DIR.mkdir(parents=True, exist_ok=True)
    data = {"schema": 1, "sig": sig, "date": DATE, "done_parts": done_parts, "findings": findings}
    data.update(extra)
    if incomplete is not None:
        data["incomplete"] = incomplete
    atomic_write_text(_run_path(name), json.dumps(mask_structure(data), ensure_ascii=False, indent=2))


def clear_run_state(name: str) -> None:
    _run_path(name).unlink(missing_ok=True)


def _target(target: str) -> tuple[str, Path, dict]:
    projects = read_projects(state_paths.REGISTRY, optional=True)
    roots = {n: (state_paths.REGISTRY.parent / m["path"].replace("\\", "/")).resolve()
             for n, m in projects.items()}
    local = Path(target).expanduser()
    path = local.resolve() if local.is_dir() and not INTEGRATED else roots.get(target)
    if path is None or not path.is_dir():
        raise ValueError("unknown directory or project")
    matches = [n for n, p in roots.items() if p == path]
    if len(matches) > 1 or (target in roots and path != roots[target]):
        raise ValueError("ambiguous project name or directory")
    return (matches[0] if matches else path.name or "project"), path, {"projects": projects}


def _analyze_part(part, intent, label, sunset, path, name):
    """Retry once when the provider gives a short, explicit wait time."""
    try:
        return analyze_glm(part, intent, label, sunset, project_dir=path, project_name=name)
    except crm.RateLimited as exc:
        wait = exc.retry_after or 0
        if not 0 < wait <= RATE_WAIT_MAX_SEC:
            raise
        crm.check_window(wait + 5)
        print(f"Rate limit, retrying in {int(wait) + 5}s", file=sys.stderr)
        time.sleep(wait + 5)
        return analyze_glm(part, intent, label, sunset, project_dir=path, project_name=name)


def _write_results(path, name, findings, meta, run_name, summary, delivery):
    output = "artifact" if meta.get("review_output") == "artifact" else "findings"
    if any(f["dimension"] == "architecture" for f in findings):
        audit_path(state_paths.WIKI_PROJECTS, run_name, DATE)
    if output != "artifact" and INTEGRATED:
        cleanup_findings_md(path)
    if output != "artifact":
        append_analysis_findings_md(path, name, findings, DATE, output)
        append_ideas_md(path, name, [f for f in findings if f.get("dimension") == "feature"], DATE)
    elif INTEGRATED:
        for row in findings:
            print(json.dumps(mask_structure(row), ensure_ascii=False), file=sys.stderr)
    page = write_architecture_audit(state_paths.WIKI_PROJECTS, run_name, findings, summary, DATE, delivery)
    if page:
        print(f"Architecture audit -> {page}", file=sys.stderr)


def main(argv=None):
    from review import parse_args
    args = parse_args(["analyze", *(sys.argv[1:] if argv is None else argv)])
    return run_analysis(args)


def run_identity(name, path):
    safe = re.sub(r"[^\w-]", "_", name)[:36].strip("_") or "project"
    return name if INTEGRATED else f"{safe}-{project_root_hash(path)[:16]}"


def run_analysis(args):
    try:
        name, path, registry = _target(args.target)
    except (OSError, ValueError) as exc:
        print(f"Cannot open project: {exc}", file=sys.stderr)
        return 1
    write = args.write or INTEGRATED
    run_name = run_identity(name, path)
    meta = registry.get("projects", {}).get(name, {})
    if getattr(current(), "preview", False):
        return _run(args, path, name, run_name, registry, meta, False)
    with _state_rmw_lock(state_paths.RUN_DIR.parent / "locks" / run_name):
        return _run(args, path, name, run_name, registry, meta, write)


def _run(args, path, name, run_name, registry, meta, write):
    seen = load_seen(state_paths.SEEN_PATH, strict=True) if write else {}
    sunset = name in load_sunset_projects(registry)
    session = getattr(current(), "session", None)
    def emit(**payload):
        if session:
            session.result = payload
        else:
            print(json.dumps(payload, ensure_ascii=False))
    try:
        selected = crm.select_files(path) if session else None
        files = selected.files if selected else crm.collect_files(path)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Cannot read project sources ({type(exc).__name__})", file=sys.stderr)
        return 1
    if not files:
        if session := getattr(current(), "session", None):
            session.prepare(name, path, files, [], [], "private", selected=selected)
            if session.preview():
                return 0
        print(f"[{name}] no production files", file=sys.stderr)
        if not INTEGRATED:
            emit(findings=[], complete=False, status="empty",
                 excluded=dict(crm.Counter(selected.selection.values())) if selected else {})
        return 0

    # Stable allocation keeps checkpoints usable as journals change between runs.
    intent_budget = min(DEFAULT_TOTAL_CAP, MAX_CHARS_PER_PART // 4)
    ctx = context.collect_context(path, name, total_cap=intent_budget)
    intent = ctx.text
    code_budget = MAX_CHARS_PER_PART - intent_budget
    code_budget = min(code_budget, getattr(current(), "part_size", None) or code_budget)
    while True:
        parts = greedy_partition(files, code_budget)
        messages = [engine.analysis_messages(p, intent, f"{name} part {i}/{len(parts)}", sunset, path, name)
                    for i, p in enumerate(parts, 1)]
        largest = max(len(user) for _, user in messages)
        if largest <= MAX_CHARS_PER_PART:
            break
        if code_budget == 1:
            raise ValueError("Analysis context exceeds the prompt budget")
        code_budget = max(1, code_budget // 2)

    # Mutable journals can change on delivery. Bind stable instructions and each source part separately.
    sig = partition_sig([("context", json.dumps([ctx.stable, sunset, current().MODELS,
                         current().GATEWAY_BASE_URL, messages[0][0], getattr(current(), "language", None),
                         project_root_hash(path), getattr(current(), "archives", False)]))], code_budget)
    verify_sig = partition_sig([("verification", json.dumps([args.no_verify, getattr(current(), "verify_model", None),
                               engine.VERIFY_SYSTEM])), *files], code_budget)
    state = (load_run_state(run_name, sig) if args.resume else None) or {}
    inputs = [coverage_manifest.part_input(sig, i, len(parts), p) for i, p in enumerate(parts, 1)]
    cached = state.get("answers", {})
    answers_by_part = {}
    all_findings, summaries, requirements = [], [], []
    verdicts = state.get("verdicts", {}) if state.get("verify_sig") == verify_sig else {}
    delivery = state.get("delivery") or uuid.uuid4().hex

    def remember(i, parsed):
        rows = mask_structure(parsed["findings"])
        summary = mask_structure(parsed.get("summary", ""))
        checks = mask_structure(parsed.get("requirements", []))
        all_findings.extend(rows)
        summaries.append(summary)
        requirements.extend(checks)
        answers_by_part[str(i)] = dict(input=inputs[i-1], findings=rows, summary=summary, requirements=checks)

    for i, proof in enumerate(inputs, 1):
        saved = cached.get(str(i), {})
        if saved.get("input") == proof:
            remember(i, saved)
    done_parts = {int(i) for i in answers_by_part}

    def checkpoint(diagnostic=None):
        save_run_state(run_name, sig, sorted(done_parts), all_findings, diagnostic,
                       summaries=summaries, requirements=requirements, verdicts=verdicts,
                       delivery=delivery, project=name, parts=len(parts), answers=answers_by_part,
                       verify_sig=verify_sig)

    if getattr(current(), "session", None):
        session = current().session
        session.prepare(name, path, files, [m for i, m in enumerate(messages, 1) if i not in done_parts],
                        ctx.included, "journals" if (args.write or current().plan) and meta.get("review_output") != "artifact"
                        else "private", verify=not args.no_verify, selected=selected, redactions=ctx.redactions)
        if session.preview():
            return 0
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
            checkpoint(diagnostic)
            if not INTEGRATED:
                emit(complete=False, status="paused", findings=all_findings, diagnostic=diagnostic)
            print(f"Stopped on {label} ({detail}). Rerun with --resume.", file=sys.stderr)
            incomplete = isinstance(exc, (crm.RateLimited, crm.RequestLimit)) or (
                not INTEGRATED and isinstance(exc, IncompleteAnalysis))
            return 2 if incomplete else 1
        remember(i, parsed)
        done_parts.add(i)
        checkpoint()

    now = time.time()
    # Keep raw findings untouched for resumption. A delivered row can still need verification.
    rows = [dict(f) for f in all_findings]
    for f in rows:
        key = f"{run_name}:{finding_hash(f)}"
        record = seen.get(key, {})
        if not isinstance(record, dict):
            raise ValueError("Invalid seen entry")
        if ((record.get("verdict") == "rejected" and record.get("sig") != sig)
                or (record.get("verdict") == "unverified" and not args.no_verify)
                or f["severity"] < (record.get("sev") or "P1")):
            seen.pop(key, None)
    fresh = filter_seen(rows, seen, now=now, project=run_name, ttl_days=SEEN_TTL_DAYS)
    if write:
        declined = existing_finding_hashes(path / "FINDINGS-archive.md", include_closed=True)
        fresh = [f for f in fresh if finding_hash(f) not in declined]
    if write or getattr(current(), "plan", False):
        known = known_ideas(path)
        fresh = [f for f in fresh if f["dimension"] != "feature"
                 or not duplicate_idea(f["description"], known)]
    new = apply_antinoise_filter(fresh, sunset)
    pending, rejected, checks = [], [], []
    logic = [f for f in new if f.get("dimension") in ("logic", "correctness")]
    if args.no_verify:
        for f in logic:
            f["verification"] = "unverified"
    elif logic:
        print(f"Checking logic ({verification_note()})", file=sys.stderr)
        missing = [f for f in logic if finding_hash(f) not in verdicts]
        results = verify_logic(missing, sources=dict(files), intent=intent)
        answers = {**verdicts, **{finding_hash(f): v for f, v in zip(missing, results)}}
        for f in logic:
            key = finding_hash(f)
            v = answers.get(key, {"pending": True})
            if not v.get("pending") and not v.get("unverified"):
                verdicts[key] = v
            quote = engine._source_fragment(dict(files), f["file"], f["lines"], radius=0)
            checks.append({"finding": dict(f, evidence=quote), **v,
                           "same_model": (getattr(current(), "verify_model", None) or
                                          current().MODELS[config.MODEL]["role"]) == current().MODELS[config.MODEL]["role"]})
        checkpoint()
        confirmed, rejected, pending = split_verdicts(logic, [answers.get(finding_hash(f), {}) for f in logic])
        new = [f for f in new if f not in rejected and f not in pending]

    if write:
        if not pending or INTEGRATED:
            _write_results(path, name, new, meta, run_name, "\n".join(summaries), delivery)
            register_seen(rejected, seen, run_name, now, sig=sig, rejected=True)
            register_seen(new, seen, run_name, now, sig=sig)
        save_project_seen(state_paths.SEEN_PATH, seen, run_name, now, SEEN_TTL_DAYS)
    if not INTEGRATED:
        unverified = sum(f.get("verification") == "unverified" for f in new)
        stats = {"received": len(rows), "known": len(rows)-len(fresh),
                 "filtered": len(fresh)-len(new)-len(rejected)-len(pending),
                 "rejected": len(rejected), "accepted": len(new)-unverified,
                 "unverified": unverified, "pending": len(pending)}
        emit(findings=new, complete=not pending, summary=summaries, counts=stats, checks=checks,
             requirements=requirements, context_complete=not ctx.diagnostics, context_errors=ctx.diagnostics)
    else:
        counts = {}
        for row in new:
            dim = row.get("dimension")
            counts[dim] = counts.get(dim, 0) + 1
        print(f"[{name}] new findings: {counts}", file=sys.stderr)

    if pending:
        checkpoint()
        print(f"{len(pending)} verdicts pending. Rerun with --resume.", file=sys.stderr)
        return 2
    clear_run_state(run_name)
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    sys.exit(main())
