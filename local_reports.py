"""Offline reports and explicit application of reviewed Markdown changes."""
import argparse
import difflib
import json
import os
import sys
import time
from itertools import islice
import tempfile
from pathlib import Path

import review_config as config
from review_runtime import current
from review_inputs import run_git, excluded_by, unwrap_json_fence
from crutils import (_under_findings_lock, atomic_write_text, cleanup_findings_md, finding_hash,
                     mask_secrets, registry_path, split_findings_blocks)
from crutils import validate_journal_root, project_root_hash
from workflow import state_paths, shell_command, active, count, crm, digest, history, load_run, read, save


def render(result, code, ru=False):
    def tr(en, russian):
        return russian if ru else en
    if "initial_requests" in result:
        unset = tr("not configured", "не задано")
        lines = [f"{result['server'] or unset} · {result['model'] or unset} · {result['preview_id']}",
                 f"{tr('Requests','Запросы')} {result['initial_requests']} · "
                 f"{tr('Characters','Символы')} {result['message_characters']}"]
        for name, p in result["projects"].items():
            modes = {"private": "локальный отчёт", "artifact": "локальный отчёт",
                     "journals": "журналы", "findings": "журнал замечаний"}
            write = modes.get(p["write"], p["write"]) if ru else p["write"]
            lines.extend([f"{name} · {write} · {tr('Parts', 'Части')} {p['parts']}", *p["files"], *p["documents"]])
            if p.get("unmerged"):
                lines.append(tr("Merge conflict", "Конфликт слияния") + " · " + ", ".join(p["unmerged"]))
            if "selection" in p:
                lines += [f"{k} · {v}" for k, v in p["selection"].items()]
        if result.get("requests"):
            lines += [m["content"] for body in result["requests"] for m in body["messages"]]
        return "\n".join(lines)
    rows = result.get("parsed", result).get("findings", [])
    status = result.get("status") or result.get("coverage", {}).get("status")
    if result.get("complete"):
        label = tr("Complete", "Ответ полный")
    elif status == "empty" or not result and not code:
        label = tr("No eligible files", "Нет подходящих файлов")
    elif status in ("paused", "capped", "skipped"):
        label = tr("Paused or skipped", "Пауза или пропуск")
    else:
        label = tr("Incomplete", "Ответ неполный")
    stats = count(rows)
    lines = [f"{label} · {tr('exit','код')} {code} · {tr('findings saved','сохранено замечаний')} {len(rows)}",
             " · ".join(f"{p} {n}" for p, n in stats.items())]
    for f in rows:
        lines.append(f"\n{f.get('severity','P3')}  {f['file']}:{f.get('lines','-')}  "
                     + (tr("unverified","не проверено") if f.get("verification") == "unverified" else ""))
        lines += [str(f[k]) for k in ("evidence", "description", "suggestion", "reason") if f.get(k)]
    if result.get("reason"):
        lines.append(str(result["reason"]))
    if result.get("checks"):
        lines += [str(c.get("reason", "")) for c in result["checks"] if c.get("reason")]
    if result.get("coverage"):
        lines += queue_rows(result["coverage"], ru)
    if result.get("plan"):
        lines.extend(p["diff"] for p in result["plan"])
    if result.get("next"):
        return "\n".join(lines + ["\n" + result["next"]])
    ident = result.get("record_id", "")
    if status in ("paused", "skipped"):
        args = ["batch", "--resume"]
    elif result.get("coverage") and not result.get("complete"):
        args = ["batch", "--repair"]
    elif not result.get("complete") and "parsed" in result:
        args = ["review", str(Path.cwd()), "--resume", ident]
    elif result.get("plan"):
        args = ["apply", ident]
    elif not ident:
        args = ["review", ".", "--explain-selection"]
    else:
        args = ["status", ident]
    return "\n".join(lines + ["\n" + shell_command(["python", "review.py", *args])])


def queue_rows(coverage, ru=False, attention=False):
    rows = ["Проект · Состояние · Файлы · Части · Новые P1/P2/P3" if ru else
            "Project · State · Files · Parts · New P1/P2/P3"]
    for name, p in coverage.get("projects", {}).items():
        if attention and p["status"] == "done" and not p["missing"]:
            continue
        parts = p["parts"]
        stats = "/".join(str(p["stats"].get(k, 0)) for k in ("P1", "P2", "P3"))
        progress = (f"{len(p['files'])}/{p['files_total']} · {parts['reviewed']}/{parts['total']}"
                    if p["known"] else ("неизвестно" if ru else "unknown"))
        state = ({"skipped": "пропуск", "done": "готово", "pending": "ожидание",
                  "error": "ошибка"}.get(p["status"], p["status"]) if ru else p["status"])
        rows.append(f"{name} · {state} · {progress} · {stats}")
    return rows


def git(path, *args):
    return run_git(path, *args, decode_stdout="replace", timeout=20)


def home_guard(home):
    parent = next((p for p in (home, *home.parents) if p.is_dir()), home)
    root = git(parent, "rev-parse", "--show-toplevel")
    if root.returncode:
        return "outside"
    tree = Path(root.stdout.strip())
    markers = [".code-review-run.json", ".project-analysis-seen.json", "logs/raw.json",
               "wiki/project/page.md", "patterns/catalog.json", "runs/example.json",
               "projects.json", "previews/" + "0"*64 + ".json", "state/.project-analysis-run-x.json",
               ".code-review-seen.json", "runs/manual/decisions.json", "runs/reparsed/example.json",
               "locks/example.lock", "patterns/.pending.json", "patterns/inactive.json",
               "patterns/.catalog.lock", "redact-patterns.txt"]
    tracked = git(tree, "ls-files", "--", str(home))
    if tracked.returncode or tracked.stdout:
        return "tracked"
    if all(git(tree, "check-ignore", "-q", "--", str(home / f)).returncode == 0 for f in markers):
        return "ignored"
    return "unsafe"


def doctor():
    projects = config.read_projects(optional=True)
    guard = home_guard(current().HOME)
    out = {"home": str(current().HOME), "home_guard": guard, "registry": str(current().REGISTRY),
           "source": "override" if getattr(getattr(current(), "runtime", None), "explicit_registry", False) else "home",
           "key_present": bool(os.getenv("CODE_REVIEW_API_KEY")), "model": current().MODELS[config.MODEL]["role"],
           "projects": {}}
    from workflow import endpoint
    out["server"] = endpoint()
    roots = {n: registry_path(m["path"]) for n, m in projects.items()}
    for name, meta in projects.items():
        path = roots[name]
        paths = (crm._git_tracked_paths(path) if path.is_dir() else [])
        if paths is None:
            paths = crm._walk_paths(path)
        matches = {}
        for rule in meta.get("review_exclude", []):
            matches[rule] = sum(excluded_by(p, path, rule) for p in paths)
        out["projects"][name] = {
            "path": str(path), "exists": path.is_dir(), "matching_exclusions": matches,
            "batch": meta.get("review_output", "artifact"),
            "analysis_with_write": meta.get("review_output", "findings"),
            "patterns": meta.get("allow_patterns") is True and meta.get("privacy") != "private",
            "conflicts": [n for n, p in roots.items() if p == path and n != name]}
    return out


def rows_for(run, project=None):
    data = run["result"]
    return [f for f in data.get("parsed", data).get("findings", [])
            if project is None or f.get("project", project) == project]


def compare(before, after):
    if (before["command"] != after["command"] or
            {k: v["root"] for k, v in before["projects"].items()} !=
            {k: v["root"] for k, v in after["projects"].items()}):
        raise ValueError("Runs cover different projects")
    def index(run):
        return {(f.get("project", ""), finding_hash(f)): f for f in rows_for(run)}
    old, new = index(before), index(after)
    older = set()
    for run in history():
        if (run["started"] < before["started"] and run["command"] == before["command"] and
                {p["root"] for p in run["projects"].values()} == {p["root"] for p in before["projects"].values()}):
            older.update(index(run))
    output = []
    for key in sorted(old.keys() | new.keys()):
        project = key[0] or next(iter(after["projects"]))
        versions = after["projects"][project]["versions"]
        if key in old and key in new:
            state = "recurring"
        elif key in new:
            state = "returned" if key in older else "new"
        else:
            coverage = after["result"].get("coverage", {}).get("projects", {}).get(project, {})
            state = ("no_longer_found" if after["complete"] and old[key]["file"] in versions
                     and not coverage.get("previous")
                     and not after["result"].get("counts", {}).get("known") else "not_rechecked")
        output.append({"status": state, "previous": old.get(key), "current": new.get(key),
                       "previous_run": before["id"], "current_run": after["id"]})
    return output


def journal_text(path):
    if path.is_symlink():
        raise ValueError("Linked journal")
    if not path.exists():
        return ""
    with path.open(encoding="utf-8", newline="") as stream:
        return stream.read()


def make_plan(run, selected=None, include_text=False):
    from panalysis.routing import append_analysis_findings_md, append_ideas_md
    import review_batch as batch
    plans = []
    date = run["started"][:10]
    for name, p in run["projects"].items():
        if p["write"] not in ("journals", "findings"):
            continue
        root = Path(p["root"])
        if selected and name not in selected:
            continue
        validate_journal_root(root)
        rows = [f for f in rows_for(run, name) if (not f.get("carried") or f.get("planned"))
                and (run["command"] == "analyze" or f.get("verification") != "unverified")]
        with tempfile.TemporaryDirectory(dir=current().HOME) as tmp:
            d = Path(tmp) / root.name
            d.mkdir()
            names = ("FINDINGS-archive.md", "FINDINGS.md") if run["command"] == "batch" else ("FINDINGS.md", "IDEAS.md")
            original = {file: journal_text(root / file) for file in names}
            for file, text in original.items():
                if text:
                    (d / file).write_text(text, encoding="utf-8", newline="\n")
            if run["command"] == "batch":
                cleanup_findings_md(d)
                batch.append_findings_md(d, name, active(rows), date=date)
            else:
                for file in ("FINDINGS-archive.md", "IDEAS-archive.md"):
                    original_archive = journal_text(root / file)
                    if original_archive:
                        (d / file).write_text(original_archive, encoding="utf-8", newline="")
                append_analysis_findings_md(d, name, rows, date)
                append_ideas_md(d, name, [f for f in rows if f["dimension"] == "feature"], date)
            for file, old in original.items():
                new = journal_text(d / file)
                headings = lambda s: {x.splitlines()[0] for x in split_findings_blocks(s)[1]}
                added = sorted(headings(new) - headings(old))
                archived = "archive" in file
                diff = "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), file, file))
                plans.append({"project": name, "file": file, "before": digest(old), "after": digest(new),
                              "added": [] if archived else added, "archive": added if archived else [],
                              "removed": sorted(headings(old) - headings(new)),
                              "existing": sorted(headings(old) & headings(new)), "diff": mask_secrets(diff)})
                if include_text:
                    plans[-1]["text"] = new
    return plans


@_under_findings_lock
def apply_project(root, name, plans):
    for p in plans:
        if p["file"] not in {"FINDINGS.md", "FINDINGS-archive.md", "IDEAS.md"}:
            raise ValueError("Unexpected journal")
        if digest(journal_text(root / p["file"])) != p["before"]:
            raise ValueError("Journal changed since preview")
    for p in plans:
        if p["before"] != p["after"]:
            atomic_write_text(root / p["file"], p["text"])


def record_delivery(run, root, name, plans):
    from panalysis.dedup import register_seen, save_project_seen
    from panalysis.routing import idea_keys, duplicate_idea
    from crutils import existing_finding_hashes
    rows = rows_for(run, name)
    changes = {p["file"] for p in plans if p["before"] != p["after"]}
    written = existing_finding_hashes(root / "FINDINGS.md") if "FINDINGS.md" in changes else set()
    ideas = idea_keys(journal_text(root / "IDEAS.md")) if "IDEAS.md" in changes else set()
    rows = [row for row in rows if finding_hash(row) in written or
            (row.get("dimension") == "feature" and duplicate_idea(row["description"], ideas))]
    if not rows:
        return
    now = time.time()
    if run["command"] == "batch":
        import review_batch as batch
        scope = f"{name}:{project_root_hash(root)}:findings"
        batch.merge_seen({f"{scope}:{finding_hash(f)}": dict(ts=now, project=name,
                          file=f["file"], sev=f.get("severity", "P3")) for f in active(rows)})
    else:
        import project_analysis as analysis
        scope = analysis.run_identity(name, root)
        seen = {}
        register_seen(rows, seen, scope, now)
        save_project_seen(analysis.state_paths.SEEN_PATH, seen, scope, now, analysis.SEEN_TTL_DAYS)


def apply_plan(run, selected):
    if not run.get("plan"):
        raise ValueError("No approved write scope")
    names = {p["project"] for p in run["plan"]}
    if selected and set(selected) - names:
        raise ValueError("Unknown project in --select")
    registry = config.read_projects(optional=run["command"] != "batch")
    progress = run.setdefault("application", {})
    pending = []
    for name in sorted(set(selected or names)):
        root = Path(run["projects"][name]["root"])
        validate_journal_root(root)
        plans = [p for p in run["plan"] if p["project"] == name]
        if not root.is_dir() or not os.access(root, os.W_OK):
            raise ValueError("Write permission changed")
        if run["command"] == "batch":
            meta = registry.get(name, {})
            if meta.get("review_output") != "findings" or registry_path(meta["path"]) != root.resolve():
                raise ValueError("Write permission changed")
        if any(registry_path(m["path"]) == root.resolve() and m.get("review_output") == "artifact"
               for m in registry.values()):
            raise ValueError("Write permission changed")
        allowed = {"FINDINGS.md", "FINDINGS-archive.md", "IDEAS.md"}
        for p in plans:
            if p["file"] not in allowed:
                raise ValueError("Unexpected journal")
            path = root / p["file"]
            if path.exists() and not os.access(path, os.W_OK):
                raise ValueError("Write permission changed")
        if name in progress and all(digest(journal_text(root / p["file"])) == p["after"] for p in plans):
            if progress[name] != "applied":
                pending.append((name, root, plans, True))
            continue
        regenerated = make_plan(run, [name], include_text=True)
        if len(plans) != len(regenerated):
            raise ValueError("Plan changed, preview again")
        for old, new in zip(plans, regenerated):
            # A previous attempt can have finished one journal before its sibling failed.
            if (progress.get(name) == "applying" and old["file"] == new["file"]
                    and old["after"] == new["before"] == new["after"]):
                continue
            if old != {k: v for k, v in new.items() if k != "text"}:
                raise ValueError("Plan changed, preview again")
        pending.append((name, root, regenerated, False))
    if not pending:
        raise ValueError("Selection already applied")
    applied = []
    for name, root, plans, done in pending:
        progress[name] = "applying"
        save(state_paths.RUNS / (run["id"] + ".json"), run)
        if not done:
            apply_project(root, name, plans)
        original = [p for p in run["plan"] if p["project"] == name]
        record_delivery(run, root, name, original)
        progress[name] = "applied"
        save(state_paths.RUNS / (run["id"] + ".json"), run)
        applied.extend(p["file"] for p in plans if p["before"] != p["after"])
    return {"applied": applied}


def decision_queue(run):
    records = read_decisions()
    rows = list(run["result"].get("checks", []))
    checked = {(c["finding"].get("project"), finding_hash(c["finding"])) for c in rows}
    rows += [{"finding": f} for f in rows_for(run) if (f.get("project"), finding_hash(f)) not in checked]
    out = []
    for item in rows:
        f = item["finding"]
        name = f.get("project") or next(iter(run["projects"]), "")
        project = run["projects"].get(name, {"root": name, "versions": {}})
        rel = f["file"]
        version = project["versions"].get(rel)
        key = digest([project["root"], finding_hash(f)])
        record = records.get(key, {})
        if record and record.get("version") != version:
            record = {"decision": "recheck"}
        out.append({**item, "key": key, "version": version, "manual": record})
    return out


def read_decisions():
    path = state_paths.RUNS / "manual" / "decisions.json"
    return read(path) if path.is_file() else {}


def render_local(command, data):
    if command in ("history", "status"):
        records = [data] if command == "status" else data
        lines = ["ID · Started · Command · Status · Model · P1/P2/P3"]
        for row in records:
            counts = "/".join(str(row.get("counts", {}).get(k, 0)) for k in ("P1", "P2", "P3"))
            lines.append(" · ".join([str(row.get(k, "-")) for k in
                                      ("id", "started", "command", "status", "model")] + [counts]))
            if command == "status":
                lines.extend(str(row[k]) for k in ("report", "invocation", "invalid_checkpoints") if k in row)
                if row.get("batch_state"):
                    lines.append("batch · " + row["batch_state"]["status"])
                lines.extend("analyze · " + str(s.get("project", "-")) for s in row.get("analysis_state", []))
    elif command in ("compare", "judge"):
        lines = []
        for i, item in enumerate(data, 1):
            row = item.get("finding") or item.get("current") or item["previous"]
            state = item.get("status") or item.get("manual", {}).get("decision", "-")
            lines.append(f"{i} · {state} · {row.get('severity', 'P3')} · {row['file']} · {row['description']}")
    else:
        lines = [f"{k} · {v}" for k, v in data.items()]
    return "\n".join(" ".join(line.splitlines()) for line in lines)


def main(command, argv):
    from review import parse_args
    args = argv if isinstance(argv, argparse.Namespace) else parse_args([command, *argv])
    run = load_run(args.id) if getattr(args, "id", None) else None
    if command == "doctor":
        data = doctor()
    elif command == "status":
        data = run or next(history(), {})
        if not run:
            checkpoint = current().HOME / ".code-review-run.json"
            data["analysis_state"] = []
            for path in [checkpoint, *(current().HOME / "state").glob(".project-analysis-run-*.json")]:
                if not path.exists() and not path.is_symlink():
                    continue
                try:
                    state = read(path)
                    if not isinstance(state, dict):
                        raise ValueError("Invalid checkpoint")
                    if path == checkpoint:
                        import runstate
                        data["batch_state"] = runstate.load_run(path)
                    elif isinstance(state.get("done_parts"), list):
                        data["analysis_state"].append(state)
                    else:
                        raise ValueError("Invalid checkpoint")
                except (ValueError, OSError):
                    data.setdefault("invalid_checkpoints", []).append(path.name)
    elif command == "history":
        data = [{k: r[k] for k in ("id", "started", "command", "model", "status", "report", "counts")}
                | {"projects": list(r["projects"]), "remaining": r["result"].get("coverage", {}).get(
                    "not_reviewed", r["result"].get("pending", [])), "retry": r["result"].get("paused_until_ts")}
                for r in islice(history(), args.limit)]
    elif command == "compare":
        data = compare(run, load_run(args.current))
    elif command == "apply":
        data = apply_plan(run, args.select)
    elif command == "judge":
        data = decision_queue(run)
        if args.decision:
            if not args.item or not 1 <= args.item <= len(data) or args.decision == "reject" and not args.reason:
                raise ValueError("Select an item with --item and supply --reason for rejection")
            item = data[args.item-1]
            path = state_paths.RUNS / "manual/decisions.json"
            with config._state_rmw_lock(path):
                decisions = read_decisions()
                decisions[item["key"]] = {"decision": args.decision, "reason": mask_secrets(args.reason),
                                          "version": item["version"], "run": args.id}
                save(path, decisions)
            data = decision_queue(run)
    else:
        matches = [r for r in run["replies"] if r["part"] == args.part and
                   (not args.project or args.project == r["project"])]
        if len(matches) != 1:
            raise ValueError("Choose one saved part and project")
        part = matches[0]
        raw = part.get("raw_content")
        reasons = []
        if raw:
            try:
                obj = config.strict_json(unwrap_json_fence(raw))
            except (TypeError, ValueError, RecursionError):
                obj = None
            all_rows = obj if isinstance(obj, list) else obj.get("findings") if isinstance(obj, dict) else None
            if not isinstance(all_rows, list):
                all_rows = []
                reasons.append("invalid_envelope")
        else:
            all_rows = part.get("findings", [])
            reasons.append("masked_recovery_only")
        rows = []
        for index, row in enumerate(all_rows):
            if run["command"] == "analyze":
                from panalysis.engine import _complete_response
                try:
                    accepted = _complete_response(json.dumps({"findings": [row]}), "stop")
                except ValueError:
                    accepted = None
            else:
                accepted = crm.parse_findings(json.dumps([row]), validate_review=True)
            if not accepted or accepted.get("_partial"):
                reasons.append({"index": index, "reason": "invalid_fields"})
            else:
                for finding in accepted["findings"]:
                    saved = next((f for f in part.get("findings", [])
                                  if finding_hash(f) == finding_hash(finding)), {})
                    for field in ("verification", "reason", "_suppress"):
                        if field in saved:
                            finding[field] = saved[field]
                    rows.append(finding)
        data = {"original_complete": part["complete"], "findings": rows, "recovered": len(rows),
                "rejected": len(all_rows)-len(rows), "reasons": reasons}
        save(state_paths.RUNS / "reparsed" / f"{args.id}-{args.part}-{digest(data)[:12]}.json", data)
    if args.format == "text":
        import re
        print(re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", render_local(command, data)))
    else:
        print(json.dumps(data, ensure_ascii=False))
    if command == "doctor" and (data["home_guard"] in ("tracked", "unsafe") or
                                any(m["conflicts"] or not m["exists"] for m in data["projects"].values())):
        return 1
    return 0
