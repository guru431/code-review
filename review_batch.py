#!/usr/bin/env python3
"""Run a resumable batch review in registry order."""
import socket
from contextlib import ExitStack
import uuid
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import traceback
from datetime import date, datetime
from pathlib import Path

import coverage_manifest
import review_config as config
from review_runtime import StatePaths, current
from review_inputs import read_projects, strict_json
import runstate
from source_chunks import source_path
from crutils import (MAX_CHARS_PER_PART, PARTITION_THRESHOLD, FindingsLockTimeout,
                     _under_findings_lock, atomic_write_text,
                     cleanup_findings_md, existing_finding_hashes, filter_seen,
                     finding_hash, findings_header, first_section_offset,
                     greedy_partition, load_seen, mask_secrets, mask_structure,
                     project_root_hash, registry_path, save_seen)

REGISTRY = config.REGISTRY
ROOT = config.HOME
VSC_ROOT = config.PROJECTS_ROOT
CRON_DIR = config.STATE_DIR
LOG_DIR = CRON_DIR / "logs"
RAW_DIR = LOG_DIR / "code-review-cron_raw"
SEEN_TTL_DAYS = 30
TELEGRAM_ENABLED = os.environ.get("CODE_REVIEW_TELEGRAM", "1" if config.INTEGRATED else "0").strip().lower() not in (
    "0", "false", "no", "off", "disabled")
DATE = datetime.now().strftime("%Y-%m-%d")

import review_core as crm

PROVIDER_MAP = config.PROVIDER_MAP
DEFAULT_PROVIDER = next(iter(PROVIDER_MAP))
PROVIDER = os.environ.get("CODE_REVIEW_PROVIDER", DEFAULT_PROVIDER)
ERROR_RATE_THRESHOLD = float(os.environ.get("CODE_REVIEW_ERROR_RATE", "0.5"))
MIN_ATTEMPTED = int(os.environ.get("CODE_REVIEW_MIN_ATTEMPTED", "3"))
MAX_CHARS = int(os.environ.get("CODE_REVIEW_MAX_CHARS_PER_PART", str(MAX_CHARS_PER_PART)))
THRESHOLD = int(os.environ.get("CODE_REVIEW_PARTITION_THRESHOLD", str(PARTITION_THRESHOLD)))

if PROVIDER not in PROVIDER_MAP:
    raise SystemExit(f"Unknown CODE_REVIEW_PROVIDER: {PROVIDER}. Available: {list(PROVIDER_MAP)}")
PROVIDER_ALIAS, PROVIDER_TAG, _seen_suffix, _state_suffix = PROVIDER_MAP[PROVIDER]
SEEN_PATH = CRON_DIR / f".code-review-seen{_seen_suffix}.json"
RUN_PATH = CRON_DIR / f".code-review-run{_state_suffix}.json"
_FORCE_ENV = os.environ.get("CODE_REVIEW_FORCE", "0")
FORCE = _FORCE_ENV in ("1", "takeover")
TAKEOVER = _FORCE_ENV == "takeover"
BIWEEKLY = os.environ.get("CODE_REVIEW_BIWEEKLY", "0") == "1"
RUN_ISOWEEK_PARITY = 1


def _percentage_limit(key: str, default: float) -> float:
    value = float(os.environ.get(key, default))
    if not 0 <= value <= 100:
        raise ValueError(f"{key} must be between 0 and 100")
    return value


def monthly_budget_limit(today: date | None = None) -> float:
    return _percentage_limit("CODE_REVIEW_MAX_MONTHLY_PCT", config.MAX_MONTHLY_PCT)


MAX_MONTHLY_PCT = monthly_budget_limit()
MAX_WEEKLY_PCT = _percentage_limit("CODE_REVIEW_MAX_WEEKLY_PCT", config.MAX_WEEKLY_PCT)
MAX_PARTS = int(os.environ.get("CODE_REVIEW_MAX_PARTS", "0"))
INFRA_RETRY_WINDOWS = 3
RETRY_DELAY_SEC = 30 * 60
CURSOR_PATH = CRON_DIR / f".code-review-cursor{_state_suffix}.json"
LOG_PATH = LOG_DIR / (f"code-review-cron_{DATE}.log" if PROVIDER == DEFAULT_PROVIDER
                      else f"code-review-cron_{PROVIDER}_{DATE}.log")
SKIP_NAMES: set[str] = set()
DEFAULT_OUTPUT = "findings" if config.INTEGRATED else "artifact"
REVIEW_OUTPUTS = ("findings", "artifact")


def runtime_paths(runtime):
    home = runtime.home
    logs = home / "logs"
    return dict(ROOT=home, REGISTRY=runtime.registry, LOG_DIR=logs, RAW_DIR=logs / "code-review-cron_raw",
                LOG_PATH=logs / LOG_PATH.name, SEEN_PATH=home / SEEN_PATH.name, RUN_PATH=home / RUN_PATH.name,
                CURSOR_PATH=home / CURSOR_PATH.name, MAX_PARTS=int(os.getenv("CODE_REVIEW_MAX_PARTS", "0")))


state_paths = StatePaths(globals(), runtime_paths)


def review_output(meta: dict | None) -> str:
    """Only an explicit opt-in or a trusted integration may write project journals."""
    value = (meta or {}).get("review_output", DEFAULT_OUTPUT)
    if value not in REVIEW_OUTPUTS:
        print(f"Unknown review_output {value!r}. Using {DEFAULT_OUTPUT}.", file=sys.stderr)
        return DEFAULT_OUTPUT
    return value


# Filter placeholders and rank speculative findings separately from secret masking.
SUPPRESS_PATTERNS = [
    (re.compile(r"\[REDACTED(?:-[\w-]+)?\]|<placeholder>|<your[- ]?key>|\bexample[_-]?key\b|\bx{6,}\b", re.I), "skip"),
    (re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}"
                r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
                r"|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3})\b"), "downgrade"),
    (re.compile(r"ssh-(rsa|ed25519|dss|ecdsa)\s+AAAA[A-Za-z0-9+/=]+"), "skip"),
    (re.compile(r"\bтеоретически\b|\bмогло\s+бы\b|\bпотенциально\b|hypothetically", re.I), "downgrade_theoretical"),
]


INFRA_ERROR_RE = re.compile(
    r"\b(?:URLError|TimeoutError|ConnectionError|ConnectionResetError|"
    r"ConnectionRefusedError|ConnectionAbortedError|RemoteDisconnected|"
    r"IncompleteRead)\b|HTTP (?:Error )?50[0234]\b|WinError 10061|Connection refused")


def is_infra_error(err: str) -> bool:
    return bool(INFRA_ERROR_RE.search(err or ""))


AUTH_ERROR_RE = re.compile(r"HTTP (?:Error )?40[13]\b")


def is_auth_error(err: str) -> bool:
    return bool(AUTH_ERROR_RE.search(err or ""))


def suppress_false_positives(findings: list) -> list:
    out = []
    for f in findings:
        f["original_severity"] = f.get("severity")
        haystack = f.get("evidence", "")
        if f.get("category", "").lower() not in ("security", "secrets", "credentials"):
            out.append(f)
            continue
        action = None
        for pat, act in SUPPRESS_PATTERNS:
            if (act == "downgrade" and not re.search(
                    r"\b(ip|address|host|адрес\w*)\b", f.get("description", ""), re.I)):
                continue
            desc = f.get("description", "")
            if act == "skip":
                subject = re.search(r"(?i)\b(?:key|secret|password|token|credentials?|ключ\w*|парол\w*|секрет\w*|токен\w*)\b", desc)
                literal = re.search(r"(?i)hard[- ]?cod|literal|embedded|exposed|redacted|зашит|захардкож|торчит|в коде", desc)
                if not subject or not literal:
                    continue
            if pat.search(desc if act == "downgrade_theoretical" else haystack):
                action = act
                break
        if action:
            f.setdefault("_suppress", []).append(action)
        if action == "skip":
            continue
        if action == "downgrade" and f.get("severity") == "P1":
            f["severity"] = "P2"
            f.setdefault("_suppress", []).append("downgrade_lan_ip")
        if action == "downgrade_theoretical" and f.get("severity") == "P1":
            f["severity"] = "P3"
        out.append(f)
    return out


def call_llm(user_msg: str, system: str) -> tuple[dict, str]:
    spec = crm.state_paths.MODELS[PROVIDER_ALIAS]
    if spec["channel"] != "gateway":
        raise RuntimeError(f"Unknown channel: {spec['channel']}")
    result = crm.call_gateway(spec, system, user_msg)
    content = result["response"]["choices"][0]["message"].get("content", "") or ""
    return result, content if isinstance(content, str) else ""


UNANSWERED_TAIL_CHARS = 2000


def review_part(label: str, files: list, system: str, *, user_msg=None) -> dict:
    if user_msg is None:
        user_msg = crm.build_user_message(files, project_label=label)
    try:
        result, content = call_llm(user_msg, system)
    except (crm.RateLimited, crm.RunDeadlinePassed, crm.RequestLimit):
        raise
    except crm.ContextLimit as e:
        return {"error": str(e), "unanswered": True, "finish_reason": "context_length"}
    except (KeyError, IndexError, AttributeError, TypeError):
        return {"error": "UnansweredPart: invalid response envelope", "unanswered": True}
    except Exception as e:
        return {"error": mask_secrets(f"{type(e).__name__}: {e}")}
    finish_reason = result["response"]["choices"][0].get("finish_reason")
    parsed = crm.parse_findings(content, validate_review=True, files=files)
    if parsed is None or not isinstance(parsed.get("findings"), list):
        what = "empty response" if not content.strip() else "unparseable response"
        message = result["response"]["choices"][0]["message"]
        reasoning = message.get("reasoning_content") or message.get("reasoning") or ""
        return {"error": f"UnansweredPart: {what}, finish_reason={finish_reason}",
                "unanswered": True, "finish_reason": finish_reason,
                "usage": result["response"].get("usage", {}),
                "reasoning_tail": mask_secrets(str(reasoning))[-UNANSWERED_TAIL_CHARS:],
                "content_tail": f"{len(content)} chars"}
    return {
        "elapsed_s": result.get("elapsed_s"),
        "provider": "gateway",
        "role": result["response"].get("model") or crm.state_paths.MODELS[PROVIDER_ALIAS]["role"],
        "usage": result["response"].get("usage", {}),
        "raw_content": content,
        "finish_reason": finish_reason,
        "partial": bool(parsed.get("_partial")) or finish_reason != "stop",
        "findings": parsed.get("findings", []),
    }


def normalize_severity(f: dict) -> None:
    raw = f.get("severity")
    crm.normalize_severity(f)
    if f["severity"] != raw:
        f.setdefault("_suppress", []).append(f"severity_from:{raw}")


def persist_part(project_dir: Path, name: str, findings: list, seen: dict,
                 output: str = DEFAULT_OUTPUT, *, save: bool = True) -> dict:
    delta = {"total": len(findings), "after_suppress": 0, "new": 0,
             "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        normalize_severity(f)
    kept = suppress_false_positives([f for f in findings if crm.is_active(f)])
    delta["after_suppress"] = len(kept)
    # Existing integrations use a shared key space for cross-tool deduplication.
    scope = None if config.INTEGRATED else f"{name}:{project_root_hash(project_dir)}:{output}"
    new_findings = filter_seen(kept, seen, now=time.time(), project=scope)
    if not new_findings:
        return delta
    if output == "artifact":
        existing = existing_finding_hashes(project_dir / "FINDINGS.md")
        existing.update(existing_finding_hashes(project_dir / "FINDINGS-archive.md", include_closed=True))
        written = [x for x in new_findings if finding_hash(x) not in existing]
    else:
        written = append_findings_md(project_dir, name, new_findings)
    # Record only entries that survived the second, journal-level deduplication.
    if not written:
        return delta
    now = time.time()
    for f in written:
        if not getattr(current(), "plan", False):
            f["delivered"] = True
        h = finding_hash(f)
        key = f"{scope}:{h}" if scope is not None else h
        seen[key] = {"ts": now, "project": name, "file": mask_secrets(f.get("file")),
                     "sev": f.get("severity")}
        sev = f.get("severity", "P3")
        delta[sev] = delta.get(sev, 0) + 1
    delta["new"] = len(written)
    if save:
        merge_seen(seen)
    return delta


def merge_seen(seen):
    if getattr(current(), "plan", False):
        return
    with config._state_rmw_lock(state_paths.SEEN_PATH):
        latest = load_seen(state_paths.SEEN_PATH, strict=True)
        for key, entry in seen.items():
            if entry.get("ts", 0) >= latest.get(key, {}).get("ts", 0):
                latest[key] = entry
        save_seen(state_paths.SEEN_PATH, latest, SEEN_TTL_DAYS)


def checkpoint(state: dict) -> None:
    try:
        runstate.save_run(state_paths.RUN_PATH, state)
    except OSError as e:
        print(f"[state] could not save checkpoint: {e}", file=sys.stderr)


def review_project(name: str, path: Path, seen: dict, state: dict,
                   output: str = DEFAULT_OUTPUT) -> dict:
    session = getattr(current(), "session", None)
    selected = crm.select_files(path) if session and session.planning else None
    files = (selected.files if selected else session.sources[name]
             if session and name in session.sources else crm.collect_files(path))
    root_hash = project_root_hash(path)
    if not files:
        if session and session.planning:
            session.prepare(name, path, files, [], [], output, selected=selected)
        state["projects"].pop(name, None)
        return {"skipped": True, "reason": "no production files"}
    previous = state["projects"].get(name, {})
    if previous.get("project_root_hash") != root_hash or previous.get("review_output") != output:
        previous = {}
        state["projects"].pop(name, None)
    limit = previous.get("retry_max_chars", previous.get("max_chars", state.get("max_chars", MAX_CHARS)))
    limit = min(limit, getattr(current(), "part_size", None) or limit)
    sig = runstate.partition_sig(files, limit)
    carried = {}
    if previous.get("sig") == sig and previous.get("carried_files"):
        trusted = repair_baseline({"projects": {name: previous}})[name]
        if not set(previous["carried_files"]).issubset(trusted):
            previous["sig"] = None
    if previous.get("sig") == sig:
        pending_names = set(previous.get("pending_files", [rel for rel, _ in files]))
        pending = [(rel, text) for rel, text in files if rel in pending_names]
    else:
        if state.get("repair"):
            baseline = state.get("repair_baseline", {}).get(name, {})
            if previous:
                baseline = {**baseline, **repair_baseline({"projects": {name: previous}})[name]}
            carried = {rel: baseline[rel] for rel, text in files
                       if rel in baseline
                       and baseline[rel].get("project_root_hash") == root_hash
                       and baseline[rel].get("review_output") == output
                       and baseline[rel]["sha256"] == coverage_manifest.file_digest(text)}
        pending = [(rel, text) for rel, text in files if rel not in carried]
    total_chars = sum(len(c) for _, c in pending)
    if total_chars + sum(len(rel)+52 for rel, _ in pending) > min(THRESHOLD, limit):
        partitions = greedy_partition(pending, limit)
    else:
        partitions = [pending] if pending else []
    n_parts = len(partitions)
    plan_sig = runstate.partition_sig(pending, limit)

    entry = runstate.project_entry(state, name, sig, n_parts)
    if previous.get("sig") != sig:
        entry["pending_files"] = [rel for rel, _ in pending]
        entry["carried_files"] = carried
        if previous.get("stats"):
            entry["stats"] = dict(previous["stats"])
    entry["project_root_hash"] = root_hash
    entry["planned"] = {str(i): [r for r, _ in part] for i, part in enumerate(partitions, 1)}
    entry["max_chars"] = limit
    coverage_manifest.start_project(entry, len(files))
    entry["review_output"] = output
    records = entry["coverage"]["parts"]
    done_parts = set()
    for i in entry["done_parts"]:
        ref = records.get(str(i), {})
        if 1 <= i <= n_parts:
            expected = coverage_manifest.part_input(plan_sig, i, n_parts, partitions[i - 1])
            recorded = ref.get("review_input") or {}
            # Another slot may have changed without changing this request's input.
            if (all(recorded.get(key) == expected[key] for key in ("part", "of", "sha256"))
                    and valid_part(ref, name, root_hash, output)):
                done_parts.add(i)
                continue
        records.pop(str(i), None)
    entry["done_parts"] = sorted(done_parts)
    if session and session.planning:
        messages = [(crm.effective_system_prompt(path, name, [source_path(r) for r, _ in part]),
                     crm.build_user_message(part, decisions=crm.prior_decisions(
                         path, name, [source_path(r) for r, _ in part]))) for i, part in enumerate(partitions, 1) if i not in done_parts]
        session.prepare(name, path, files, messages, [], output, selected=selected)
        return {}
    if len(done_parts) == n_parts:
        return {"resumed": True, "parts": n_parts, **entry["stats"]}
    safe_name = name.replace("/", "_").replace("\\", "_").encode("utf-8")[:32].decode("utf-8", "ignore")
    origin = {"project_root_hash": root_hash, "run_id": state.get("run_id")}
    cleanup = not done_parts and output != "artifact" and not getattr(current(), "plan", False)
    unanswered = []

    ordered_parts = list(enumerate(partitions, start=1))
    if resume_from := entry.get("resume_from_part"):
        first = resume_from - 1
        ordered_parts = ordered_parts[first:] + ordered_parts[:first]
    for part_n, part_files in ordered_parts:
        if part_n in done_parts or not part_files:
            continue
        review_input = coverage_manifest.part_input(plan_sig, part_n, n_parts, part_files)
        attempt = uuid.uuid4().hex
        raw_stem = f"{safe_name}{_state_suffix}_{DATE}_p{part_n}of{n_parts}_{attempt}"
        if os.name == "nt" and len(str(state_paths.RAW_DIR / raw_stem)) > 210:
            raw_stem = attempt
            if len(str(state_paths.RAW_DIR / raw_stem)) > 210:
                raise ValueError("Select a shorter --home path for batch artifacts")
        deadline = state.get("deadline_ts")
        if deadline is not None and time.time() >= deadline:
            raise RunDeadlinePassed(f"review deadline passed at [{name}] part {part_n}/{n_parts}")
        started = state.get("parts_started", state.get("parts_done", 0))
        if state_paths.MAX_PARTS and started >= state_paths.MAX_PARTS:
            raise PartBudgetExhausted(f"{started} parts started (limit {state_paths.MAX_PARTS})")
        crm.check_window()
        if cleanup:
            entry["cleanup"] = cleanup_findings_md(path)
            cleanup = False
        state["parts_started"] = started + 1
        entry["parts_started"] = entry.get("parts_started", 0) + 1
        label = f"project `{name}` part {part_n}/{n_parts}" if n_parts > 1 else f"project `{name}`"
        part_chars = sum(len(c) for _, c in part_files)
        print(f"  [{name}] part {part_n}/{n_parts}: {len(part_files)} files, {part_chars} chars",
              file=sys.stderr)

        state["heartbeat_ts"] = time.time()
        checkpoint(state)

        system = (session.systems[name].pop(0) if session else
                  crm.effective_system_prompt(path, name, [source_path(r) for r, _ in part_files]))
        decisions = "" if session else crm.prior_decisions(path, name, [source_path(r) for r, _ in part_files])
        options = {}
        if session or decisions:
            options["user_msg"] = (session.users[name].pop(0) if session else
                                   crm.build_user_message(part_files, label, decisions=decisions))
        current().deadline = deadline
        try:
            res = review_part(label, part_files, system, **options)
            if ("error" in res and not (session and session.limit and session.requests >= session.limit)
                    and not is_auth_error(res["error"])
                    and not re.search(r"HTTP(?:Error:| Error)?\s*[45]\d\d", res["error"])):
                state["heartbeat_ts"] = time.time()
                checkpoint(state)
                crm.check_window(5)
                time.sleep(5)
                crm.check_window()
                res = review_part(label, part_files, system, **options)
        finally:
            current().deadline = None
        if "error" in res:
            if res.get("unanswered"):
                unanswered.append(f"p{part_n}={res.get('finish_reason')}")
                entry.setdefault("unanswered", {})[str(part_n)] = res.get("finish_reason")
                entry["retry_max_chars"] = min(entry.get("retry_max_chars", limit), max(2_000, part_chars // 2))
                state_paths.RAW_DIR.mkdir(parents=True, exist_ok=True)
                atomic_write_text(state_paths.RAW_DIR / f"{raw_stem}.unanswered.json",
                    json.dumps(mask_structure({
                    "project": name, **origin,
                    "part": part_n,
                    "of": n_parts,
                    "review_input": review_input,
                    "part_chars": part_chars,
                    "error": res["error"],
                    "finish_reason": res.get("finish_reason"),
                    "usage": res.get("usage", {}),
                    "reasoning_tail": res.get("reasoning_tail", "") if config.INTEGRATED else "",
                    "content_tail": res.get("content_tail", ""),
                    "provider": "gateway",
                    "alias": PROVIDER_ALIAS,
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                }), ensure_ascii=False, indent=2))
                continue
            return {"error": res["error"]}

        # Artifacts can be the only durable copy. Delay deduplication until the
        # write succeeds so a full disk cannot hide findings from a later retry.
        plan = getattr(current(), "plan", False)
        staged = seen.copy() if plan or output == "artifact" and res["findings"] else seen
        delta = persist_part(path, name, res["findings"], staged,
                             "artifact" if plan else output, save=staged is seen)
        delta["elapsed_s"] = max(0.0, res.get("elapsed_s") or 0.0)

        if session:
            session.add_reply(name, part_n, {**res, "artifact": f"{raw_stem}.json"})
        raw_json = json.dumps(
            mask_structure({
                "project": name,
                "part": part_n,
                "of": n_parts,
                "review_input": review_input,
                "part_chars": part_chars,
                "elapsed_s": res.get("elapsed_s"),
                "usage": res.get("usage", {}),
                "raw_content": res.get("raw_content", ""),
                "finish_reason": res.get("finish_reason"),
                "partial": res.get("partial", False),
                "delta": delta,
                "review_output": output, "plan": plan,
                "provider": res.get("provider"),
                "role": res.get("role"),
                "target": name,
                **origin,
                "alias": PROVIDER_ALIAS,
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "parsed": {"findings": res["findings"]},
                "proof": response_proof(res["findings"]),
            }),
            ensure_ascii=False,
            indent=2,
        )
        state_paths.RAW_DIR.mkdir(parents=True, exist_ok=True)
        atomic_write_text(state_paths.RAW_DIR / f"{raw_stem}.json", raw_json)
        entry.setdefault("answers", []).append(f"{raw_stem}.json")
        if staged is not seen and not plan:
            seen.update(staged)
            if delta["new"]:
                merge_seen(seen)

        if res.get("partial"):
            # Keep valid findings, but retry this part and withhold its coverage.
            for key, value in delta.items():
                entry["stats"][key] = entry["stats"].get(key, 0) + value
            reason = "length" if res.get("finish_reason") == "length" else "partial"
            entry.setdefault("unanswered", {})[str(part_n)] = reason
            entry["retry_max_chars"] = min(entry.get("retry_max_chars", limit), max(2_000, part_chars // 2))
            unanswered.append(f"p{part_n}={reason}")
            checkpoint(state)
            continue
        runstate.mark_part_done(state, name, part_n, delta, now=time.time())
        entry.get("unanswered", {}).pop(str(part_n), None)
        coverage_manifest.record_part(entry, part_n, part_files, DATE,
            raw_file=f"{raw_stem}.json", review_input=review_input)
        state["parts_done"] = state.get("parts_done", 0) + 1
        checkpoint(state)

    if unanswered:
        return {"error": f"UnansweredPart: {len(unanswered)}/{n_parts} parts without "
                         f"a valid response ({', '.join(unanswered)})"}
    return {"parts": n_parts, **state["projects"][name]["stats"]}


@_under_findings_lock
def append_findings_md(project_dir: Path, project_name: str, findings: list, date=None) -> list:
    from crutils import read_for_rewrite
    if not findings:
        return []
    f = project_dir / "FINDINGS.md"
    existing_hashes = existing_finding_hashes(f)
    existing_hashes.update(existing_finding_hashes(project_dir / "FINDINGS-archive.md", include_closed=True))
    findings = [x for x in findings if finding_hash(x) not in existing_hashes]
    if not findings:
        return []
    default_header = findings_header(project_name)
    sev_rank = {"P1": 0, "P2": 1, "P3": 2}
    ordered = sorted(findings, key=lambda x: sev_rank.get(x.get("severity", "P3"), 3))
    entries = []
    from panalysis.routing import _mask
    for finding in ordered:
        sev = finding.get("severity", "P3")
        cat = _mask(str(finding.get("category", "")))
        desc = _mask((finding.get("description", "") or "").strip())
        sug = _mask((finding.get("suggestion", "") or "").strip())
        file_ref = _mask(f"{finding.get('file','')}:{finding.get('lines','')}")
        head_desc = desc[:60] + ("..." if len(desc) > 60 else "")
        ev = mask_secrets(" ".join((finding.get("evidence") or "").split()))[:300]
        ev_line = f"**Evidence:** `{ev}`\n" if ev else ""
        entries.append(
            f"## {date or DATE} · code-review {PROVIDER_TAG}: {head_desc} [{sev}]\n"
            f"<!-- finding:{finding_hash(finding)} -->\n"
            f"**Context:** auto-cron `{config.WEEKLY_TASK or 'batch'}` (provider={PROVIDER}), file {file_ref}, category={cat}\n"
            f"**What:** {desc}\n"
            f"{ev_line}"
            f"**Proposal:** {sug}\n"
            f"**Status:** open\n\n"
        )
    existing = read_for_rewrite(f) if f.exists() else ""
    if existing is None:
        return []
    if existing.lstrip("\ufeff").lstrip().startswith("# Findings"):
        off = first_section_offset(existing)
        head, body = (existing[:off], existing[off:]) if off is not None else (existing, "")
        head = head.rstrip("\r\n") + "\n\n"
    else:
        head, body = default_header, existing
    atomic_write_text(f, head + "".join(entries) + body)
    return ordered


def send_telegram_digest(state: dict, degraded_info: tuple | None, remaining: list) -> None:
    totals = {"P1": 0, "P2": 0, "P3": 0}
    rows = []
    artifact_rows = []
    artifacts = 0
    counted = 0
    completed = set(state.get("completed", []))
    errors = state.get("errors", {})
    skipped = state.get("skipped", {})
    for name in state["queue"]:
        st = state["projects"].get(name)
        if not st:
            continue
        counted += int(name in completed and name not in errors and name not in skipped)
        counts = {sev: st["stats"].get(sev, 0) for sev in ("P1", "P2", "P3")}
        if st.get("review_output") == "artifact":
            artifacts += sum(counts.values())
            for sev, n in counts.items():
                totals[sev] += n
            if any(counts.values()):
                artifact_rows.append(
                    f"  {name}: {sum(counts.values())} новых (P1={counts['P1']} "
                    f"P2={counts['P2']} P3={counts['P3']}), в FINDINGS не пишутся")
            continue
        for sev, n in counts.items():
            totals[sev] += n
        if any(counts.values()):
            rows.append(f"  {name}: P1={counts['P1']} P2={counts['P2']} P3={counts['P3']}")
    log_rel = (state_paths.LOG_PATH.relative_to(state_paths.ROOT) if state_paths.LOG_PATH.is_relative_to(state_paths.ROOT) else state_paths.LOG_PATH).as_posix()
    if not any(totals.values()):
        msg = f"✅ Code review {PROVIDER_TAG} {DATE}: новых находок нет, проверено проектов: {counted}"
    else:
        head = f"🔍 Code review {PROVIDER_TAG} {DATE}: новые находки P1={totals['P1']} P2={totals['P2']} P3={totals['P3']}"
        rows_str = "\n".join(rows) if rows else "  (см. лог)"
        msg = f"{head}\n\n{rows_str}\n\nЖурнал: {log_rel}"
    if artifacts:
        msg += f"\nВ журналах проектов: {sum(totals.values())-artifacts}, в отдельных отчётах: {artifacts}"
    if errors:
        msg += f"\nПроектов с ошибками: {len(errors)}"
    if state.get("status") in {"capped", "abandoned"}:
        msg += f"\nПричина остановки: {state.get('stop_reason') or 'истекло время, отведённое на прогон'}"
    if artifact_rows:
        try:
            raw_rel = state_paths.RAW_DIR.relative_to(state_paths.ROOT).as_posix()
        except ValueError:
            raw_rel = state_paths.RAW_DIR.as_posix()
        msg += f"\n\nв артефакт ({raw_rel}):\n" + "\n".join(artifact_rows)
    msg += f"\n\nокон: {state.get('windows', 1)}"
    cov = coverage_manifest.run_manifest(state, DATE, PROVIDER, state.get("status"), remaining)
    if not cov["complete"]:
        msg = "Ревью завершено частично\n" + msg
    msg += (f"\nпокрытие: {cov['parts']['reviewed']}/{cov['parts']['total']} частей, "
            f"{cov['files_reviewed']} файлов"
            + ("" if cov["complete"] else " — прогон НЕполный"))
    if remaining:
        msg += f"\nне отревьюено ({len(remaining)}): {', '.join(remaining)}"
    unanswered = [fr for st in state["projects"].values()
                  for fr in (st.get("unanswered") or {}).values()]
    if unanswered:
        msg += (f"\nчастей без ответа: {len(unanswered)} "
                f"(length: {sum(1 for fr in unanswered if fr == 'length')})")
    if degraded_info:
        n_err, n_att, samples = degraded_info
        msg = (
            f"⚠️ Code review {PROVIDER_TAG} {DATE}: ошибки в {n_err} из {n_att} проектов\n"
            f"Ошибки: {'; '.join(samples)}\n\n"
        ) + msg
    for chunk in _split_telegram(msg):
        config.notify(chunk)


def _split_telegram(text: str, limit: int = 4000) -> list:
    if len(text) <= limit:
        return [text]
    chunks: list = []
    cur = ""
    for line in text.split("\n"):
        while len(line) > limit:
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(line[:limit])
            line = line[limit:]
        if cur and len(cur) + 1 + len(line) > limit:
            chunks.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        chunks.append(cur)
    return chunks


def send_telegram_error(message: str) -> None:
    send_telegram_note(f"🔴 Ошибка задачи Code Review {DATE}: {mask_secrets(message)[:500]}")


def assess_degraded(summary: list) -> tuple[bool, int, int, list]:
    attempted = [r for _, r in summary if not (isinstance(r, dict) and "skipped" in r)]
    errored = [r for r in attempted
               if isinstance(r, dict) and "error" in r
               and "429" not in str(r["error"]) and "RateLimited" not in str(r["error"])]
    n_att, n_err = len(attempted), len(errored)
    degraded = n_att > 0 and n_att >= MIN_ATTEMPTED and n_err / n_att >= ERROR_RATE_THRESHOLD
    samples = sorted({r["error"] for r in errored})[:3]
    return degraded, n_att, n_err, samples


class PartBudgetExhausted(Exception):
    """The batch has used all its parts, including those before a restart."""


RunDeadlinePassed = crm.RunDeadlinePassed


def rotate_queue(names: list, start_at: str | None) -> list:
    if not start_at or start_at not in names:
        return list(names)
    i = names.index(start_at)
    return names[i:] + names[:i]


def load_cursor() -> tuple[str | None, dict | None]:
    try:
        data = json.loads(state_paths.CURSOR_PATH.read_text(encoding="utf-8"))
        return data.get("next"), data.get("carry")
    except Exception:
        return None, None


def save_cursor(name: str | None, carry: dict | None = None) -> None:
    try:
        payload = {"next": name, "ts": DATE}
        if carry:
            payload["carry"] = carry
        atomic_write_text(state_paths.CURSOR_PATH, json.dumps(payload, ensure_ascii=False))
    except Exception as e:
        print(f"[cursor] save failed: {e}", file=sys.stderr)


def budget_gate() -> str | None:
    """Skip a new run when a measured weekly or monthly quota is exhausted."""
    thresholds = {"weekly": MAX_WEEKLY_PCT, "monthly": MAX_MONTHLY_PCT}
    pct = {w: v for w, v in config.usage_percent(PROVIDER).items() if w in thresholds}
    if not pct:
        return None
    for window, value in pct.items():
        limit = thresholds[window]
        if value >= limit:
            label = "недельная" if window == "weekly" else "месячная"
            return f"{label} квота использована на {value:.0f}% при пороге {limit:.0f}%"
    print("[budget] " + ", ".join(f"{w} {v:.0f}%<{thresholds[w]:.0f}%"
                                  for w, v in pct.items()), file=sys.stderr)
    return None


def send_telegram_note(message: str) -> bool:
    if not TELEGRAM_ENABLED:
        print(f"[telegram disabled] {message}", file=sys.stderr)
        return False
    return config.notify(message)


def alert_limit(state: dict, category: str, message: str) -> None:
    if not TELEGRAM_ENABLED:
        return
    alerts = state.setdefault("limit_alerts", [])
    if category in alerts:
        return
    if send_telegram_note(f"⚠️ Code review {PROVIDER_TAG} {DATE}: {message}"):
        alerts.append(category)
        runstate.save_run(state_paths.RUN_PATH, state)


def alert_start_quota(reason: str) -> None:
    if not TELEGRAM_ENABLED:
        return
    stamp = state_paths.RUN_PATH.with_suffix(".quota-alert")
    try:
        if stamp.read_text(encoding="utf-8") == DATE:
            return
    except FileNotFoundError:
        pass
    if send_telegram_note(f"⚠️ Code review {PROVIDER_TAG} {DATE}: запуск отложен — {reason}."):
        atomic_write_text(stamp, DATE)


def rate_limit_delay(error: crm.RateLimited) -> float:
    return min(86400, max(error.retry_after or 0, RETRY_DELAY_SEC))


def provider_retry_delay() -> float | None:
    spec = crm.state_paths.MODELS[PROVIDER_ALIAS]
    try:
        crm.call_gateway(spec, "ping", "ping")
    except (crm.RateLimited, crm.RunDeadlinePassed, crm.RequestLimit):
        raise
    except Exception as e:
        print(f"[probe] {type(e).__name__}: {e}", file=sys.stderr)
        return RETRY_DELAY_SEC
    return None


def pause_on_limit(state: dict, category: str, reason: str, wait: float, *, seen=None, project=None) -> int:
    state["status"] = "paused"
    state["paused_until_ts"] = time.time() + wait
    runstate.save_run(state_paths.RUN_PATH, state)
    if seen is not None:
        merge_seen(seen)
    publish(state, reason=reason)
    left = len(runstate.remaining_projects(state))
    retry = datetime.fromtimestamp(state["paused_until_ts"]).astimezone().strftime("%Y-%m-%d %H:%M %z")
    location = f" на проекте «{project}»" if project else ""
    next_check = (f"Следующая попытка — {retry}." if state["paused_until_ts"] < state["deadline_ts"]
                  else "Время прогона истечёт до следующей попытки.")
    message = f"Ревью приостановлено{location}. {reason}. Проектов в очереди: {left}. {next_check}"
    print(f"[code-review-cron] {message}", file=sys.stderr)
    alert_limit(state, category, message)
    return 0


def pause_on_provider_limit(state: dict, error: crm.RateLimited, **kwargs) -> int:
    category = "gateway budget" if error.budget else "provider rate limit"
    reason = "Исчерпан бюджет или квота" if error.budget else "Достигнут лимит частоты запросов"
    return pause_on_limit(state, category, f"{reason} (HTTP {error.code})", rate_limit_delay(error), **kwargs)


def boot_ts() -> float | None:
    if os.name == "posix":
        clock = getattr(time, "CLOCK_BOOTTIME", None)
        return time.time() - time.clock_gettime(clock) if clock is not None else None
    try:
        import ctypes
        tick = ctypes.windll.kernel32.GetTickCount64
        tick.restype = ctypes.c_ulonglong
        return time.time() - tick() / 1000.0
    except (AttributeError, OSError):
        return None


def pause_on_auth_error(state: dict, name: str, err: str, seen: dict) -> int:
    state["status"] = "paused"
    state["paused_until_ts"] = time.time() + RETRY_DELAY_SEC
    alert = not state.get("auth_alerted")
    state["auth_alerted"] = True
    runstate.save_run(state_paths.RUN_PATH, state)
    publish(state, reason="authentication")
    merge_seen(seen)
    left = len(runstate.remaining_projects(state))
    print(f"[code-review-cron] PAUSED: authentication failed at [{name}]: {err}; "
          f"{left} projects left, retry in {RETRY_DELAY_SEC // 60} min", file=sys.stderr)
    if alert:
        send_telegram_note(
            f"🔑 Code review {PROVIDER_TAG} {DATE}: шлюз отклонил ключ на проекте «{name}» ({err}). "
            f"Ревью приостановлено. Проектов в очереди: {left}.")
    return 0


def summary_from_state(state: dict) -> list:
    summary = []
    for name in state["queue"]:
        if name in state.get("skipped", {}):
            summary.append((name, {"skipped": state["skipped"][name]}))
        elif name in state.get("errors", {}):
            summary.append((name, {"error": state["errors"][name]}))
        elif name in state.get("completed", []):
            entry = state["projects"].get(name, {})
            summary.append((name, {**entry["stats"], "answers": entry.get("answers", [])}
                            if entry else {"new": []}))
    return summary


def finalize(state: dict, status: str) -> int:
    state["status"] = status
    runstate.save_run(state_paths.RUN_PATH, state)
    summary = summary_from_state(state)
    degraded, n_att, n_err, samples = assess_degraded(summary)
    degraded_info = (n_err, n_att, samples) if degraded else None
    remaining = runstate.remaining_projects(state)
    coverage = coverage_manifest.run_manifest(state, DATE, PROVIDER, status, remaining)
    state_paths.LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    publish(state, coverage)
    if TELEGRAM_ENABLED:
        try:
            send_telegram_digest(state, degraded_info, remaining)
        except Exception as e:
            print(f"send_telegram failed: {e}", file=sys.stderr)
    rc = 0
    if status == "abandoned" and remaining:
        save_cursor(remaining[0], state["projects"].get(remaining[0]))
        print(f"[code-review-cron] ABANDONED, {len(remaining)} projects left "
              f"(cursor → {remaining[0]})", file=sys.stderr)
        rc = 1
    if degraded:
        print(f"[code-review-cron] DEGRADED: {n_err}/{n_att} failed, log={state_paths.LOG_PATH}", file=sys.stderr)
        rc = 1
    if status == "done" and (remaining or coverage["incomplete_projects"]):
        print("[code-review-cron] incomplete coverage: "
              + ", ".join(coverage["incomplete_projects"]), file=sys.stderr)
        rc = 1
    if rc:
        return 2 if getattr(current(), "session", None) and not degraded else rc
    if status == "capped":
        print(f"[code-review-cron] capped at {state.get('parts_done', 0)} parts "
              f"(MAX_PARTS={state_paths.MAX_PARTS}), {len(remaining)} projects left, log={state_paths.LOG_PATH}",
              file=sys.stderr)
        return 0
    print(f"[code-review-cron] {status}, log={state_paths.LOG_PATH}", file=sys.stderr)
    return 0


def repair_baseline(state: dict) -> dict:
    """Reuse only files whose saved raw responses are complete and parseable."""
    result = {}
    proofs = {}
    baseline = state.get("repair_baseline", {})
    entries = state.get("projects", {})
    for name in baseline.keys() | entries.keys():
        entry = entries.get(name, {"n_parts": 0})
        trusted = {}
        candidates = {**baseline.get(name, {}), **coverage_manifest.project_manifest(entry)["files"]}
        for rel, rec in candidates.items():
            refs = rec.get("fragments", [rec])
            if not refs:
                continue
            checked = []
            for ref in refs:
                filename = ref.get("raw_file")
                review_input = ref.get("review_input")
                if (not isinstance(filename, str) or Path(filename).name != filename
                        or not isinstance(review_input, dict) or not review_input.get("sha256")
                        or not review_input.get("plan") or review_input.get("part") != ref.get("part")):
                    break
                if filename not in proofs:
                    try:
                        raw = strict_json((state_paths.RAW_DIR / filename).read_text(encoding="utf-8"))
                        proofs[filename] = complete_raw_proof(raw)
                    except (OSError, ValueError):
                        proofs[filename] = None
                raw = proofs[filename]
                if (raw is None or raw.get("project") != name
                        or raw.get("project_root_hash") != ref.get("project_root_hash")
                        or raw.get("review_output") != ref.get("review_output")
                        or raw.get("part") != ref.get("part")
                        or raw.get("of") != review_input.get("of")
                        or raw.get("review_input") != review_input):
                    break
                checked.append({**ref, "raw_file": filename})
            else:
                trusted[rel] = {**rec, "raw_file": checked[-1]["raw_file"]}
                if rec.get("fragments"):
                    trusted[rel]["fragments"] = checked
        result[name] = trusted
    return result


def response_proof(rows):
    wire = json.dumps(mask_structure(rows), sort_keys=True, ensure_ascii=False)
    return {"count": len(rows), "sha256": hashlib.sha256(wire.encode()).hexdigest()}


def complete_raw_proof(raw):
    if (not isinstance(raw, dict) or raw.get("partial") is not False
            or raw.get("finish_reason") != "stop"):
        return None
    recorded = raw.get("parsed")
    rows = recorded.get("findings") if isinstance(recorded, dict) else None
    if "proof" in raw:
        if (not isinstance(rows, list) or not all(crm.valid_review_finding(f) for f in rows)
                or raw["proof"] != response_proof(rows)):
            return None
    parsed = crm.parse_findings(raw.get("raw_content"), validate_review=True)
    if (not parsed or parsed.get("_partial") or not isinstance(parsed.get("findings"), list)
            or (rows is not None and len(rows) != len(parsed["findings"]))):
        return None
    if "proof" in raw and any(
            any(expected.get(k) != item.get(k) for k in ("file", "description", "suggestion", "evidence"))
            for expected, item in zip(rows, parsed["findings"])):
        return None
    return raw


def valid_part(ref, name, root_hash, output):
    filename = ref.get("raw_file")
    if not isinstance(filename, str) or Path(filename).name != filename:
        return False
    try:
        raw = strict_json((state_paths.RAW_DIR / filename).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (complete_raw_proof(raw) is not None and raw.get("project") == name
            and raw.get("project_root_hash") == root_hash and raw.get("review_output") == output
            and raw.get("review_input") == ref["review_input"])


def load_review_projects() -> dict | None:
    try:
        projects = read_projects(state_paths.REGISTRY)
        if not isinstance(projects, dict) or not projects:
            raise ValueError("expected a nonempty projects object")
        filenames = set()
        for name, meta in projects.items():
            if (not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", name)
                    or any(part in (".", "..") for part in name.split("/"))
                    or not isinstance(meta, dict)
                    or not isinstance(meta.get("path", ""), str)):
                raise ValueError(f"invalid project definition for {name!r}")
            stem = name.replace("/", "_").casefold()
            if stem in filenames:
                raise ValueError(f"artifact name collision for {name!r}")
            filenames.add(stem)
    except (OSError, ValueError) as exc:
        detail = f"Cannot read {state_paths.REGISTRY.name} ({exc})"
        print(f"[code-review-cron] {detail}", file=sys.stderr)
        send_telegram_note(f"code-review {PROVIDER_TAG} {DATE}: {detail}")
        return None
    return projects


def publish(state, coverage=None, reason=None):
    if coverage is None:
        coverage = coverage_manifest.run_manifest(state, DATE, PROVIDER, state["status"],
                                                  runstate.remaining_projects(state))
    report = {"run_id": state["run_id"], "summary": summary_from_state(state),
              "coverage": coverage, "paused_until_ts": state.get("paused_until_ts"),
              "parts_started": state.get("parts_started", 0), "reason": reason}
    path = state_paths.LOG_PATH.with_name(state_paths.LOG_PATH.stem + "_" + uuid.uuid4().hex[:16] + ".log")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, ensure_ascii=False, indent=2)
    atomic_write_text(path, data)
    atomic_write_text(state_paths.LOG_PATH, data)
    print(f"batch {state['run_id']} {state['status']} {path}", file=sys.stderr)
    session = getattr(current(), "session", None)
    if session:
        session.batch = {**report, "report": str(path)}


def _new_state(projects, last, repair, now):
    cursor, carry = load_cursor()
    if last and last["status"] in ("paused", "running") and not repair and not FORCE:
        remaining = runstate.remaining_projects(last)
        if remaining:
            cursor = remaining[0]
            carry = last.get("projects", {}).get(cursor)
    queue = rotate_queue(list(projects), cursor)
    state = runstate.new_run(PROVIDER, DATE, queue, now)
    if repair:
        state.update(repair=True, repair_baseline=repair_baseline(last) if last else {},
                     max_chars=MAX_CHARS)
        # Revalidate the exact fragment plan in review_project before crediting parts.
        for name, old in (last or {}).get("projects", {}).items():
            trusted = state["repair_baseline"].get(name, {})
            if (name in queue and old.get("done_parts")
                    and len(trusted) < old.get("coverage", {}).get("files_total", 0)):
                state["projects"][name] = {**old, "stats": dict(runstate._EMPTY_STATS), "answers": []}
    elif cursor in projects and carry:
        state["projects"][cursor] = {**carry, "stats": dict(runstate._EMPTY_STATS)}
    return state


def plan_queue(state, projects, session):
    import copy
    plan = copy.deepcopy(state)
    session.planning = True
    if session.args.resume and session.limit != 1:
        body = crm.request_body(crm.state_paths.MODELS[PROVIDER_ALIAS], "ping", "ping")
        session.bodies.append(body)
        session.inputs["probe"] = True
    for name in plan.get("completed", []):
        if name in projects:
            path = registry_path(projects[name]["path"])
            entry = plan.get("projects", {}).get(name, {})
            if path.is_dir() and entry.get("project_root_hash") == project_root_hash(path):
                selected = crm.select_files(path)
                proved = coverage_manifest.project_manifest(entry)["files"]
                selected.files = [(label, body) for label, body in selected.files
                                  if proved.get(label, {}).get("sha256") == coverage_manifest.file_digest(body)]
                session.prepare(name, path, selected.files, [], [], review_output(projects[name]), selected=selected)
    for name in runstate.remaining_projects(plan):
        if name in projects and name not in SKIP_NAMES:
            meta = projects[name]
            path = registry_path(meta["path"])
            if path.is_dir():
                review_project(name, path, {}, plan, review_output(meta))
    session.planning = False
    return 0 if session.preview() else None


def main(argv: list) -> int:
    from review import parse_args
    args = parse_args(["batch", *argv])
    return run_batch(args)


def run_batch(args):
    if getattr(current(), "preview", False):
        return _main(args)
    waiting = None
    if args.wait_for_pause:
        last = runstate.load_run(state_paths.RUN_PATH)
        if last and last["status"] == "paused" and last["provider"] == PROVIDER:
            wait = min(last["paused_until_ts"], last["deadline_ts"]) - time.time()
            if 0 < wait <= RETRY_DELAY_SEC:
                waiting = last["run_id"]
                print(f"[code-review-cron] retry in {wait:.0f}s", file=sys.stderr)
                time.sleep(wait)
    with ExitStack() as stack:
        try:
            lock_options = {"required": True} if config.INTEGRATED else {}
            handle = stack.enter_context(config._state_rmw_lock(state_paths.RUN_PATH, wait=0, **lock_options))
        except TimeoutError:
            print("batch skipped: active run", file=sys.stderr)
            if session := getattr(current(), "session", None):
                session.batch = {"reason": "active run", "status": "skipped"}
            return 0
        if handle is not None:
            owner = dict(pid=os.getpid(), hostname=socket.gethostname(), started_ts=time.time())
            handle.seek(0)
            handle.write(json.dumps(owner).encode("utf-8"))
            handle.truncate()
            handle.flush()
        return _main(args, waiting)


def _main(args, waiting=None):
    resume, repair = args.resume, args.repair
    now = time.time()
    state = runstate.load_run(state_paths.RUN_PATH)
    session = getattr(current(), "session", None)

    def skip(reason):
        print(f"batch skipped: {reason}", file=sys.stderr)
        if session:
            if session.dry:
                session.preview_data = {"reason": reason, "status": "skipped", "send": False}
            else:
                snapshot = state or runstate.new_run(PROVIDER, DATE, [], now)
                publish({**snapshot, "status": "skipped"}, reason=reason)
        return 0

    if session and session.dry and not resume:
        projects = load_review_projects()
        if projects is None:
            return 1
        preview_state = _new_state(projects, state, repair, now)
        return plan_queue(preview_state, projects, session)

    catch_up = (resume and config.WEEKLY_TASK and PROVIDER == DEFAULT_PROVIDER
                and runstate.missed_weekend_start(state, PROVIDER, now, config.SCHEDULE_TIMEZONE))
    if catch_up:
        print("[code-review-cron] checking whether a missed weekend run can start",
              file=sys.stderr)
        reason = budget_gate()
        if reason:
            print(f"[code-review-cron] budget: skipped — {reason}", file=sys.stderr)
            alert_start_quota(reason)
            return 0
        try:
            result = subprocess.run(["schtasks", "/run", "/tn", config.WEEKLY_TASK],
                                    capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"[code-review-cron] could not start scheduled review: {exc}", file=sys.stderr)
            return 1
        if result.returncode:
            print(f"[code-review-cron] scheduler refused review: rc={result.returncode}",
                  file=sys.stderr)
            return 1
        print("[code-review-cron] review requested from scheduler", file=sys.stderr)
        return 0

    if resume:
        if state is None or state.get("provider") != PROVIDER:
            return skip("no matching run, use batch")
        if waiting and (state["run_id"] != waiting or state["status"] != "paused"):
            return skip("queue changed, check status")
        local = state.get("hostname") == socket.gethostname() and not getattr(current(), "preview", False)
        if not (local and state["status"] == "running") and not runstate.is_resumable(state, now, boot_ts()):
            if state["status"] == "running":
                retry = datetime.fromtimestamp(state["heartbeat_ts"] + runstate.STALE_RUNNING_SEC)
                return skip(f"active run, check status or retry batch --resume at {retry}")
            return skip(f"{state['status']}, use batch --repair for gaps or batch for a fresh run")
        if now >= state["deadline_ts"]:
            if getattr(current(), "preview", False):
                return skip("expired, use batch --repair")
            return finalize(state, "abandoned")
        if now < state.get("paused_until_ts", 0.0) and not getattr(current(), "preview", False):
            return skip(f"retry batch --resume at {datetime.fromtimestamp(state['paused_until_ts'])}")
        projects = load_review_projects()
        if projects is None:
            return 1
        if session and plan_queue(state, projects, session) == 0:
            return 0
        if reason := budget_gate():
            return pause_on_limit(state, "subscription quota", reason, RETRY_DELAY_SEC)
        current().deadline = state["deadline_ts"]
        try:
            retry_delay = None if session and session.limit == 1 else provider_retry_delay()
        except crm.RateLimited as e:
            return pause_on_provider_limit(state, e)
        except crm.RequestLimit:
            state["stop_reason"] = "достигнут лимит запросов на запуск"
            return finalize(state, "capped")
        except crm.RunDeadlinePassed:
            return finalize(state, "abandoned")
        finally:
            current().deadline = None
        if retry_delay is not None:
            state["status"] = "paused"
            state["paused_until_ts"] = time.time() + retry_delay
            runstate.save_run(state_paths.RUN_PATH, state)
            publish(state)
            return 0
        state["windows"] = state.get("windows", 1) + 1
        print(f"[code-review-cron] resume window {state['windows']}, "
              f"{len(runstate.remaining_projects(state))} projects left", file=sys.stderr)
    else:
        iso_week = datetime.now().isocalendar()[1]
        if BIWEEKLY and not FORCE and iso_week % 2 != RUN_ISOWEEK_PARITY:
            print(f"[code-review-cron] biweekly: skipping ISO week {iso_week} "
                  f"(review only on odd weeks)", file=sys.stderr)
            return skip("outside scheduled week, use batch next week")
        if (state and state.get("provider") == PROVIDER and state.get("status") == "running"
                and state.get("hostname") != socket.gethostname()
                and not runstate.is_resumable(state, now, boot_ts()) and not TAKEOVER):
            age_min = int((now - state.get("heartbeat_ts", now)) / 60)
            print(f"[code-review-cron] run {state.get('run_id')} still active (heartbeat "
                  f"{age_min} min ago). Override using "
                  f"CODE_REVIEW_FORCE=takeover", file=sys.stderr)
            return skip("active run, check status")
        if not FORCE:
            reason = budget_gate()
            if reason:
                print(f"[code-review-cron] budget: skipped — {reason}", file=sys.stderr)
                alert_start_quota(reason)
                return skip(reason + ", retry batch after reset")
        projects = load_review_projects()
        if projects is None:
            return 1
        if state and state.get("provider") != PROVIDER:
            print(f"[code-review-cron] skipping foreign state for provider="
                  f"{state.get('provider')}", file=sys.stderr)
            state = None
        unfinished = state if state and state["status"] in ("paused", "running") and not FORCE and not repair else None
        state = _new_state(projects, state, repair, now)
        queue = state["queue"]
        if session and plan_queue(state, projects, session) == 0:
            return 0
        if unfinished:
            finalize(unfinished, "abandoned")
            if session:
                session.batch = {}
        print(f"[code-review-cron] starting {DATE} provider={PROVIDER} "
              f"from={queue[0] if queue else '-'}", file=sys.stderr)

    state_paths.RUN_PATH.parent.mkdir(parents=True, exist_ok=True)
    state["status"] = "running"
    state["hostname"] = socket.gethostname()
    state["parts_started"] = 0
    state["paused_until_ts"] = 0.0
    state["heartbeat_ts"] = time.time()
    runstate.save_run(state_paths.RUN_PATH, state)

    seen = load_seen(state_paths.SEEN_PATH, strict=True)

    for name in runstate.remaining_projects(state):
        state["active_project"] = name
        meta = projects.get(name, {})
        if name in SKIP_NAMES:
            print(f"[{name}] skipped: known not-code", file=sys.stderr)
            state["skipped"][name] = "not-code"
            state["completed"].append(name)
            continue
        path_s = meta.get("path")
        if not path_s:
            state["skipped"][name] = "no path in registry"
            state["completed"].append(name)
            continue
        path = registry_path(path_s)
        if not path.is_dir():
            print(f"[{name}] path missing: {path}", file=sys.stderr)
            state["skipped"][name] = f"path missing: {path}"
            state["completed"].append(name)
            continue

        try:
            res = review_project(name, path, seen, state, review_output(meta))
        except (PartBudgetExhausted, crm.RequestLimit) as e:
            if isinstance(e, PartBudgetExhausted):
                state["stop_reason"] = f"достигнут лимит частей на запуск ({state_paths.MAX_PARTS})"
            else:
                state["stop_reason"] = "достигнут лимит запросов на запуск"
            runstate.save_run(state_paths.RUN_PATH, state)
            merge_seen(seen)
            save_cursor(name, state["projects"].get(name))
            print(f"[code-review-cron] CAPPED at [{name}]: {e}", file=sys.stderr)
            return finalize(state, "capped")
        except RunDeadlinePassed as e:
            runstate.save_run(state_paths.RUN_PATH, state)
            merge_seen(seen)
            print(f"[code-review-cron] {e}", file=sys.stderr)
            return finalize(state, "abandoned")
        except crm.RateLimited as e:
            return pause_on_provider_limit(state, e, seen=seen, project=name)
        except FindingsLockTimeout as e:
            state["errors"][name] = f"FindingsLockTimeout: {e}"
            checkpoint(state)
            continue
        except Exception as e:
            tb = mask_secrets(traceback.format_exc())
            print(f"[{name}] exception:\n{tb}", file=sys.stderr)
            err = mask_secrets(f"{type(e).__name__}: {e}")
            if is_auth_error(err):
                return pause_on_auth_error(state, name, err, seen)
            state["errors"][name] = err
            if not is_infra_error(err):
                state["completed"].append(name)
            runstate.save_run(state_paths.RUN_PATH, state)
            continue

        if "error" in res:
            if is_auth_error(res["error"]):
                return pause_on_auth_error(state, name, res["error"], seen)
            state["errors"][name] = res["error"]
            if res["error"].startswith("UnansweredPart:"):
                state["repair"] = True
                checkpoint(state)
                reasons = set(state["projects"].get(name, {}).get("unanswered", {}).values())
                if reasons & {"length", "context_length"}:
                    alert_limit(state, "model token limit",
                                f"Достигнут лимит токенов на проекте «{name}». "
                                "Непроверенные части остались в очереди. При повторе они будут разбиты на меньшие части.")
                continue
            if is_infra_error(res["error"]):
                print(f"[{name}] infrastructure failure, project "
                      f"pending: {res['error']}", file=sys.stderr)
                runstate.save_run(state_paths.RUN_PATH, state)
                continue
        else:
            state["errors"].pop(name, None)
            if "skipped" in res:
                state["skipped"][name] = res.get("reason", "skipped")
        state["completed"].append(name)
        checkpoint(state)

    merge_seen(seen)
    state.pop("active_project", None)
    left = runstate.remaining_projects(state)
    now = time.time()
    if left and now < state["deadline_ts"] and state.get("infra_pauses", 0) < INFRA_RETRY_WINDOWS:
        state["infra_pauses"] = state.get("infra_pauses", 0) + 1
        state["status"] = "paused"
        state["paused_until_ts"] = now + RETRY_DELAY_SEC
        runstate.save_run(state_paths.RUN_PATH, state)
        publish(state, reason="retry")
        print(f"[code-review-cron] PAUSED: {len(left)} projects need a retry "
              f"({', '.join(left)}), retry in {RETRY_DELAY_SEC // 60} min "
              f"({state['infra_pauses']}/{INFRA_RETRY_WINDOWS})", file=sys.stderr)
        return 0
    if left:
        save_cursor(left[0], state["projects"].get(left[0]))
    else:
        save_cursor(None)
    return finalize(state, "done")


def cli():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:
        tb = mask_secrets(traceback.format_exc())
        sys.stderr.write(tb)
        send_telegram_error(f"{type(e).__name__}: {e}")
        sys.exit(2)


if __name__ == "__main__":
    cli()
