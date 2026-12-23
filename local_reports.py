"""Offline reports and explicit application of reviewed Markdown changes."""
import argparse
import difflib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from importlib import import_module

import review_config as config
from crutils import (_under_findings_lock, atomic_write_text, cleanup_findings_md, finding_hash,
                     mask_secrets, registry_path, split_findings_blocks)
from workflow import RUNS, count, crm, digest, history, load_run, read, save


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
    status = result.get("coverage", {}).get("status") or result.get("status")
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
    if result.get("checks"):
        lines += [str(c.get("reason", "")) for c in result["checks"] if c.get("reason")]
    if result.get("coverage"):
        lines += queue_rows(result["coverage"], ru)
    if result.get("plan"):
        lines.extend(p["diff"] for p in result["plan"])
    if result.get("next"):
        return "\n".join(lines + ["\n" + result["next"]])
    ident = result.get("record_id", "")
    if status == "paused":
        command = "batch --resume"
    elif result.get("coverage") and not result.get("complete"):
        command = "batch --repair"
    elif not result.get("complete") and "parsed" in result:
        command = "review " + json.dumps(str(Path.cwd()), ensure_ascii=False) + " --resume " + ident
    elif result.get("plan"):
        command = "apply " + ident
    elif not ident:
        command = "review . --explain-selection"
    else:
        command = "status " + ident
    return "\n".join(lines + ["\npython review.py " + command])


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
    return subprocess.run(["git", "-C", str(path), *args], env=config.git_env(), timeout=20,
                          encoding="utf-8", capture_output=True, errors="replace")


def home_guard(home):
    parent = next((p for p in (home, *home.parents) if p.is_dir()), home)
    root = git(parent, "rev-parse", "--show-toplevel")
    if root.returncode:
        return "outside"
    tree = Path(root.stdout.strip())
    markers = [".code-review-run.json", ".project-analysis-seen.json", "logs/raw.json",
               "wiki/project/page.md", "patterns/catalog.json", "runs/example.json"]
    tracked = git(tree, "ls-files", "--", str(home))
    if tracked.returncode or tracked.stdout:
        return "tracked"
    if all(git(tree, "check-ignore", "-q", "--", str(home / f)).returncode == 0 for f in markers):
        return "ignored"
    return "unsafe"


def doctor():
    projects = config.read_projects(optional=True)
    guard = home_guard(config.HOME)
    out = {"home": str(config.HOME), "home_guard": guard, "registry": str(config.REGISTRY),
           "source": "override" if os.getenv("CODE_REVIEW_REGISTRY") else "home",
           "key_present": bool(os.getenv("CODE_REVIEW_API_KEY")), "model": config.MODELS[config.MODEL]["role"],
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
        import fnmatch
        for rule in meta.get("review_exclude", []):
            rule = rule.strip("/").replace("\\", "/")
            matches[rule] = sum(any(fnmatch.fnmatch(x.relative_to(path).as_posix(), rule)
                                    for x in (p, *p.parents) if x.is_relative_to(path)) for p in paths)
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
    batch = import_module("code-review-cron")
    plans = []
    date = run["started"][:10]
    for name, p in run["projects"].items():
        if p["write"] not in ("journals", "findings"):
            continue
        root = Path(p["root"])
        if selected and name not in selected:
            continue
        rows = [f for f in rows_for(run, name) if not f.get("carried")
                and (run["command"] == "analyze" or f.get("verification") != "unverified")]
        with tempfile.TemporaryDirectory(dir=config.HOME) as tmp:
            d = Path(tmp) / root.name
            d.mkdir()
            names = ("FINDINGS-archive.md", "FINDINGS.md") if run["command"] == "batch" else ("FINDINGS.md", "IDEAS.md")
            original = {file: journal_text(root / file) for file in names}
            for file, text in original.items():
                if text:
                    (d / file).write_text(text, encoding="utf-8", newline="\n")
            if run["command"] == "batch":
                cleanup_findings_md(d)
                batch.append_findings_md(d, name, [f for f in rows if "skip" not in f.get("_suppress", [])])
            else:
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


def apply_plan(run, selected):
    if not run.get("plan"):
        raise ValueError("No approved write scope")
    for name, project in run["projects"].items():
        if selected and name not in selected:
            continue
        root = Path(project["root"])
        plans = [p for p in run["plan"] if p["project"] == name]
        if not plans:
            continue
        if run["command"] == "batch":
            meta = config.read_projects().get(name, {})
            if meta.get("review_output") != "findings" or registry_path(meta["path"]) != root:
                raise ValueError("Write permission changed")
        elif any(registry_path(m["path"]) == root and m.get("review_output") == "artifact"
                 for m in config.read_projects(optional=True).values()):
            raise ValueError("Write permission changed")
        regenerated = make_plan(run, [name], include_text=True)
        if [{k: v for k, v in p.items() if k != "text"} for p in regenerated] != plans:
            raise ValueError("Plan changed, preview again")
        apply_project(root, name, regenerated)
    return {"applied": [p["file"] for p in run["plan"] if (not selected or p["project"] in selected)
                        and p["before"] != p["after"]]}


def decision_queue(run):
    records = read_decisions()
    rows = run["result"].get("checks", []) or [{"finding": f} for f in rows_for(run)]
    out = []
    for item in rows:
        f = item["finding"]
        project = run["projects"][f.get("project") or next(iter(run["projects"]))]
        rel = f["file"]
        version = project["versions"].get(rel)
        key = digest([project["root"], finding_hash(f)])
        record = records.get(key, {})
        if record and record.get("version") != version:
            record = {"decision": "recheck"}
        out.append({**item, "key": key, "version": version, "manual": record})
    return out


def read_decisions():
    path = RUNS / "manual" / "decisions.json"
    return read(path) if path.is_file() else {}


def main(command, argv):
    p = argparse.ArgumentParser(prog=f"review.py {command}", description=config.tr(
        "Local operations. No model requests.", "Локальная операция без обращения к модели."))
    if command not in ("history", "doctor"):
        p.add_argument("id", nargs="?" if command == "status" else None)
    if command == "reparse":
        p.add_argument("--part", type=int, default=1)
        p.add_argument("--project")
    elif command == "compare":
        p.add_argument("current")
    elif command == "apply":
        p.add_argument("--select", action="append", metavar="PROJECT")
    elif command == "judge":
        p.add_argument("--item", type=int)
        p.add_argument("--decision", choices=("confirm", "reject", "reproduce"))
        p.add_argument("--reason")
    args = p.parse_args(argv)
    run = load_run(args.id) if getattr(args, "id", None) else None
    if command == "doctor":
        data = doctor()
    elif command == "status":
        data = run or next(history(), {})
        if not run:
            checkpoint = config.HOME / ".code-review-run.json"
            if checkpoint.exists():
                data["batch_state"] = read(checkpoint)
            data["analysis_state"] = [read(f) for f in (config.HOME / "state").glob(".project-analysis-run-*.json")]
    elif command == "history":
        data = [{k: r[k] for k in ("id", "started", "command", "model", "status", "report", "counts")}
                | {"projects": list(r["projects"]), "remaining": r["result"].get("coverage", {}).get(
                    "not_reviewed", r["result"].get("pending", [])), "retry": r["result"].get("paused_until_ts")}
                for r in history()]
    elif command == "compare":
        data = compare(run, load_run(args.current))
    elif command == "apply":
        data = apply_plan(run, args.select)
    elif command == "judge":
        data = decision_queue(run)
        if args.decision:
            if not args.item or not 1 <= args.item <= len(data) or args.decision == "reject" and not args.reason:
                p.error("Select an item with --item and supply --reason for rejection")
            item = data[args.item-1]
            path = RUNS / "manual/decisions.json"
            with config._state_rmw_lock(path, required=True):
                decisions = read_decisions()
                decisions[item["key"]] = {"decision": args.decision, "reason": mask_secrets(args.reason),
                                          "version": item["version"], "run": args.id}
                save(path, decisions)
            data = decision_queue(run)
    else:
        matches = [r for r in run["replies"] if r["part"] == args.part and
                   (not args.project or args.project == r["project"])]
        if len(matches) != 1:
            p.error("Choose one saved part and project")
        part = matches[0]
        raw = part.get("raw_content")
        reasons = []
        if raw:
            obj = config.strict_json(raw)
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
                rows.extend(accepted["findings"])
        data = {"original_complete": part["complete"], "findings": rows, "recovered": len(rows),
                "rejected": len(all_rows)-len(rows), "reasons": reasons}
        save(RUNS / "reparsed" / f"{args.id}-{args.part}-{digest(data)[:12]}.json", data)
    print(json.dumps(data, ensure_ascii=False))
    if command == "doctor" and (data["home_guard"] in ("tracked", "unsafe") or
                                any(m["conflicts"] or not m["exists"] for m in data["projects"].values())):
        return 1
    return 0
