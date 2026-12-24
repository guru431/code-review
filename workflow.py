"""Local request previews, immutable run records and standalone review execution."""
import hashlib
import json
import os
import shlex
from dataclasses import dataclass
import re
import sys
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import review_config as config
from review_runtime import StatePaths, current
from crutils import (atomic_write_text, greedy_partition, redact,
                     mask_structure, project_root_hash, MAX_CHARS_PER_PART)
from source_chunks import source_path

import review_core as crm
RUNS = config.HOME / "runs"


def runtime_paths(runtime):
    return dict(RUNS=runtime.home / "runs")


state_paths = StatePaths(globals(), runtime_paths)


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def read(path):
    if path.is_symlink() or path.parent.is_symlink() or path.resolve().parent != path.parent.absolute():
        raise ValueError(f"Linked state file: {path.name}")
    return config.strict_json(path.read_text(encoding="utf-8"))


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False))


def endpoint():
    from review_transport import endpoint as validate
    return validate(current().GATEWAY_BASE_URL) if current().GATEWAY_BASE_URL else ""


def active(rows):
    return [f for f in rows if crm.is_active(f)]


def count(rows):
    rows = active(rows)
    return {p: sum(f.get("severity", "P3") == p for f in rows) for p in ("P1", "P2", "P3")}


def sarif(rows, data):
    results = []
    for row in active(rows):
        normalized = dict(row)
        crm.normalize_severity(normalized)
        sev = normalized["severity"]
        item = {"ruleId": row.get("category") or row.get("dimension") or "review",
                "level": {"P1": "error", "P2": "warning", "P3": "note"}[sev],
                "message": {"text": "\n".join(row[k] for k in ("description", "evidence", "suggestion")
                                              if row.get(k))}}
        path = row.get("file", "").replace("\\", "/").removesuffix(" [index]")
        if row.get("project"):
            path = row["project"] + "/" + path
        if path:
            physical = {"artifactLocation": {"uri": quote(path)}}
            lines = [int(n) for n in re.findall(r"\d{1,9}", str(row.get("lines", ""))) if int(n)]
            if lines:
                physical["region"] = {"startLine": min(lines), "endLine": max(lines)}
            item["locations"] = [{"physicalLocation": physical}]
        results.append(item)
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Code Review"}},
            "results": results, "properties": {k: data[k] for k in ("complete", "status", "id", "counts")}}]}


def shell_command(argv):
    safe = [re.sub(r"[\x00-\x1f\x7f-\x9f]", "", str(x)) for x in argv]
    if os.name != "nt":
        return shlex.join(safe)
    return " ".join(x if re.fullmatch(r"[a-zA-Z0-9._/-]+", x) else "'" + x.replace("'", "''") + "'"
                    for x in safe)


def continue_command(args, result, record_id):
    cmd = ["python", "review.py", "--home", str(current().HOME)]
    if current().REGISTRY.is_file():
        cmd += ["--registry", str(current().REGISTRY)]
    if result.get("complete"):
        cmd += ["apply" if result.get("plan") else "status", record_id]
    elif result.get("status") == "empty":
        cmd += [args.command]
        if args.command == "review":
            cmd += [args.path or "."]
        if args.command == "analyze":
            cmd += [args.target]
        cmd += ["--explain-selection"]
    else:
        cmd += ["--lang", args.lang, "--model-lang", current().language, args.command]
        if args.command == "review":
            if args.staged:
                cmd += ["--staged"]
            elif args.diff is not None:
                cmd += ["--diff"] + ([args.diff] if args.diff else [])
            else:
                cmd += [str(Path(args.path or ".").resolve())]
                if args.part:
                    cmd += ["--part", args.part]
            if args.changed_lines:
                cmd += ["--changed-lines"]
            cmd += ["--passes", *args.passes, "--resume", record_id]
        elif args.command == "analyze":
            cmd += [str(Path(args.target).resolve()) if Path(args.target).is_dir() else args.target, "--resume"]
            for doc in args.document:
                cmd += ["--document", doc]
            for test in args.test_file:
                cmd += ["--test-file", test]
            if args.no_verify:
                cmd += ["--no-verify"]
            if args.write:
                cmd += ["--write"]
        else:
            cmd += ["--resume" if result.get("coverage", {}).get("status") == "paused" else "--repair"]
        for flag, value in (("--part-size", args.part_size), ("--max-requests", args.max_requests),
                            ("--verify-model", args.verify_model)):
            if value:
                cmd += [flag, str(value)]
        if args.cpp:
            cmd += ["--cpp"]
        if args.plan:
            cmd += ["--plan"]
        for key in ("archives", "fail_on_secret"):
            if getattr(args, key, False):
                cmd.append("--" + key.replace("_", "-"))
    return shell_command(cmd)


def load_run(run_id):
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Invalid run ID")
    data = read(state_paths.RUNS / f"{run_id}.json")
    if (not isinstance(data, dict) or data.get("schema") != 1 or data.get("id") != run_id
            or not isinstance(data.get("projects"), dict) or not isinstance(data.get("result"), dict)
            or not isinstance(data.get("replies"), list) or not isinstance(data.get("counts"), dict)
            or not all(isinstance(data.get(k), str) for k in ("started", "model", "status", "report", "command"))
            or not all(isinstance(p, dict) and isinstance(p.get("versions"), dict)
                       and isinstance(p.get("root"), str) for p in data["projects"].values())
            or type(data.get("complete")) is not bool):
        raise ValueError(f"Invalid report: {run_id}")
    result = data["result"]
    parsed = result.get("parsed", result)
    if (not isinstance(parsed, dict) or not isinstance(result.get("coverage", {}), dict)
            or not isinstance(result.get("checks", []), list)
            or not isinstance(parsed.get("findings", []), list)
            or not all(isinstance(row, dict) and isinstance(row.get("file"), str)
                       and isinstance(row.get("description"), str) for row in parsed.get("findings", []))
            or not all(isinstance(c, dict) and isinstance(c.get("finding"), dict) for c in result.get("checks", []))
            or not all(isinstance(r, dict) and type(r.get("part")) is int
                       and type(r.get("complete")) is bool for r in data["replies"])):
        raise ValueError(f"Invalid report: {run_id}")
    return data


def history():
    def modified(p):
        try:
            return p.lstat().st_mtime_ns
        except OSError:
            return -1
    for path in sorted(state_paths.RUNS.glob("*.json"), key=modified, reverse=True):
        if not path.is_symlink() and re.fullmatch(r"[a-f0-9]{32}", path.stem):
            try:
                yield load_run(path.stem)
            except (OSError, ValueError):
                print(f"Skipping invalid report {path.name}", file=sys.stderr)


@dataclass
class RunOutcome:
    result: dict
    exit_code: int
    findings: list
    checks: list
    coverage: dict
    diagnostics: list
    complete: bool

    @classmethod
    def from_session(cls, session, code):
        payload, exit_code = session.finish(session.result, code)
        result = session.batch or session.result
        diagnostics = list(result.get("context_errors", []))
        if result.get("diagnostic"):
            diagnostics.append(result["diagnostic"])
        return cls(payload, exit_code, result.get("parsed", result).get("findings", []),
                   result.get("checks", []), result.get("coverage", {}), diagnostics,
                   bool(result.get("complete")))


class Session:
    def __init__(self, args, runtime=None):
        self.runtime = runtime
        self.result = {}
        self.users = {}
        self.archive_redactions = {}
        self.selected = None
        self.args = args
        self.id = uuid.uuid4().hex
        self.model = current().MODELS[config.MODEL]["role"]
        self.dry = args.dry_run or args.show_request or args.explain_selection is not None or args.save_preview
        self.planning = False
        self.limit, self.requests = args.max_requests, 0
        self.projects, self.sources, self.systems = {}, {}, {}
        self.inputs = {"server": digest(endpoint()), "model": digest(self.model),
                       "verifier": digest(args.verify_model or self.model),
                       "command": args.command, "limit": self.limit, "plan": args.plan,
                       "write": bool(getattr(args, "write", False))}
        self.bodies, self.replies, self.batch = [], [], {}
        self.allowed = set()
        self.verify = False
        self.preview_data = None
        self.started = datetime.now().isoformat(timespec="microseconds")
        self.ready = False

    def prepare(self, name, path, files, messages, docs, output, verify=False, *, selected=None, redactions=None):
        selected = selected or crm.SelectionResult(path)
        self.users[name] = [user for _, user in messages]
        masked = {p: redact(t) for p, t in files}
        hits = {p: n for p, (_, n) in masked.items() if n}
        hits.update({p.name: n for p, n in self.archive_redactions.items() if p.parent == path})
        hits.update({k: n for k, n in (redactions or {}).items() if n})
        if hits and getattr(self.args, "fail_on_secret", False) and not self.dry:
            raise ValueError("Secret detected, request blocked")
        self.verify |= verify
        self.sources[name] = files
        self.systems[name] = [system for system, _ in messages]
        self.inputs[f"{name}/verification"] = verify
        self.inputs[f"{name}/root"] = project_root_hash(path)
        self.inputs[f"{name}/output"] = output
        for rel, text in files:
            self.inputs[f"source/{name}/{rel}"] = digest(text)
        sizes = []
        extra = set(docs)
        for i, (system, user) in enumerate(messages, 1):
            body = crm.request_body(current().MODELS[config.MODEL], system, user)
            wire = digest(body)
            self.allowed.add(wire)
            self.inputs[f"{name}/request-{i}"] = wire
            self.bodies.append(body)
            sizes.append(sum(len(m["content"]) for m in body["messages"]))
            if "## Recurring patterns" in system:
                extra.add("known-antipatterns.md")
            if (getattr(self.args, "archives", False) and not getattr(self.args, "staged", False)
                    and "adjudication denylist" in user):
                for file in ("FINDINGS-archive.md", "IDEAS-archive.md"):
                    target = path / file
                    if (file.startswith("FINDINGS") or self.args.command == "analyze") and (
                            target.is_file() and not target.is_symlink() and not crm._review_excluded(target)):
                        extra.add(file)
        excluded = {Path(p).relative_to(path).as_posix(): why for p, why in selected.selection.items()
                    if Path(p).is_relative_to(path)}
        self.projects[name] = {
            "root": str(path), "files": [p for p, _ in files],
            "characters": sum(len(t) for _, t in files),
            "masked_characters": sum(len(t) for t, _ in masked.values()), "redactions": hits,
            "versions": {p: digest(t) for p, t in files}, "documents": sorted(extra),
            "parts": len(messages), "part_characters": sizes, "write": output,
            "excluded": dict(Counter(excluded.values())), "nested_skipped": list(selected.nested_roots),
            "unmerged": list(selected.unmerged)}
        if self.args.explain_selection is not None:
            query = self.args.explain_selection.replace("\\", "/").removeprefix("./")
            self.projects[name]["selection"] = (excluded if not query else
                {query: "selected" if query in dict(files) else excluded.get(query, "outside_selection")})

    def check_body(self, body, system):
        if not self.ready:
            raise ValueError("Preview missing")
        if digest(body) in self.allowed or system == "ping":
            return
        from panalysis.engine import VERIFY_SYSTEM
        if self.verify and system == VERIFY_SYSTEM and body["model"] == (self.args.verify_model or self.model):
            return
        raise ValueError("Prepared messages changed. Preview again.")

    def preview(self):
        key = self.key = digest(self.inputs)
        expected = self.args.confirm
        if expected is not None and expected != key:
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("Invalid preview ID")
            previous = current().HOME / "previews" / (expected + ".json")
            old = read(previous) if previous.is_file() else {}
            changed = [item for item in sorted(old.keys() | self.inputs.keys())
                       if old.get(item) != self.inputs.get(item)]
            raise ValueError("Preview changed. Run --dry-run again. " + ", ".join(changed))
        if self.args.save_preview:
            save(current().HOME / "previews" / (key + ".json"), self.inputs)
        self.ready = True
        if not self.dry:
            return False
        total = sum(len(m["content"]) for body in self.bodies for m in body["messages"])
        initial = len(self.bodies)
        data = {"preview_id": key, "server": endpoint(), "model": self.model,
                "projects": self.projects, "initial_requests": initial,
                "message_characters": total, "estimated_tokens": (total+3)//4,
                "max_requests": self.limit, "retry_reserve": max(0, self.limit-initial) if self.limit else None,
                "verification": (self.args.verify_model or self.model) if self.verify else None,
                "verification_requests": ("one per disputed report" if self.args.command == "review"
                    else "one per logic finding") if self.verify else 0,
                "nested_policy": "skip", "send": False}
        if len(self.projects) == 1:
            data.update(next(iter(self.projects.values())))
        if self.args.show_request:
            data["requests"] = self.bodies
        if self.args.command == "batch":
            import review_batch
            data["max_parts"] = review_batch.state_paths.MAX_PARTS or None
        if self.args.command == "review":
            data.update(source=self.selected.versions, deleted=self.selected.deletions,
                        changed_lines=self.selected.changes, reused_parts=self.reused,
                        passes=self.args.passes)
        self.preview_data = data
        return True

    def add_reply(self, project, part, response):
        self.replies.append(mask_structure({"project": project, "part": part,
            "complete": not response.get("partial", False),
            "artifact": response.get("artifact"),
            "raw_content": response.get("raw_content"), "findings": response.get("findings", [])}))

    def review(self):
        args = self.args
        if args.staged or args.diff is not None:
            selected = crm.select_diff(args.diff, staged=args.staged)
        else:
            root = Path(args.path or ".").expanduser().resolve()
            if not root.is_dir():
                raise ValueError("Unknown directory")
            selected = crm.select_files(root)
            selected.files = crm.partition(selected.files, args.part)
        self.selected = selected
        root, files = selected.root, selected.files
        name = root.name
        groups = greedy_partition(files, args.part_size or MAX_CHARS_PER_PART)
        tasks = []
        for part in groups:
            system = crm.effective_system_prompt(root, name, [source_path(r) for r, _ in part])
            decisions = crm.prior_decisions(root, name, [source_path(r) for r, _ in part], staged=args.staged)
            user = crm.build_user_message(part, selected=selected, decisions=decisions)
            for focus in args.passes:
                instruction = "" if focus == "general" else (
                    f"\nReview independently for {focus}. Include reproduction and possible objection per finding.")
                tasks.append((part, focus, system + instruction, user))
        self.prepare(name, root, files, [(s, u) for _, _, s, u in tasks], [], "private",
                     bool(args.verify_model), selected=selected)
        self.projects[name]["source"] = selected.versions
        self.resume_key = digest({k: v for k, v in self.inputs.items() if k != "limit"})
        previous, verified = {}, {}
        if args.resume is not None:
            saved = load_run(args.resume)
            if saved.get("resume_key") != self.resume_key:
                raise ValueError("Cannot resume after an input change")
            previous = {r["part"]: r for r in saved["replies"] if r["complete"]}
            verified = {digest(c["finding"]): c for c in saved["result"].get("checks", [])
                        if not c.get("pending")}
            self.inputs["resume"] = digest([args.resume, list(previous), verified])
            self.bodies = [body for i, body in enumerate(self.bodies, 1) if i not in previous]
            self.projects[name]["part_characters"] = [sum(len(m["content"]) for m in b["messages"])
                                                        for b in self.bodies]
            self.projects[name]["parts"] = len(self.bodies)
        self.reused = sorted(previous)
        if self.preview() or not tasks:
            return 0
        findings, summaries, completed = [], [], []
        for i, (part, focus, system, user) in enumerate(tasks, 1):
            if i in previous:
                response = previous[i]
            else:
                try:
                    result = crm.call_gateway(current().MODELS[config.MODEL], system, user)
                    choice = result["response"]["choices"][0]
                    content = choice["message"]["content"]
                    parsed = crm.parse_findings(content, validate_review=True, files=part, selected=selected) or {}
                    complete = (choice.get("finish_reason") == "stop" and "findings" in parsed
                                and not parsed.get("_partial"))
                    response = mask_structure({"project": name, "part": i, "pass": focus,
                        "complete": complete, "raw_content": content,
                        "findings": parsed.get("findings", []), "summary": parsed.get("summary", "")})
                    log = {**response, "alias": config.MODEL, "role": self.model, "target": name,
                           "project_root_hash": project_root_hash(root), "timestamp": self.started,
                           "run_id": self.id, "finish_reason": choice.get("finish_reason"),
                           "parsed": mask_structure(parsed) if parsed else None}
                    save(crm.state_paths.LOG_DIR / f"multi-review_{self.id}_{i}.log", log)
                except crm.RequestLimit:
                    break
                except (KeyError, IndexError, TypeError, AttributeError):
                    response = {"project": name, "part": i, "complete": False, "pass": focus,
                                "findings": [], "reason": "invalid_envelope"}
                except (crm.RateLimited, OSError, ValueError) as exc:
                    print(crm.mask_secrets(f"{type(exc).__name__}: {exc}"), file=sys.stderr)
                    if not self.replies:
                        return 1
                    break
            self.replies.append(response)
            if response["complete"]:
                completed.append(i)
            summaries.append(response.get("summary", ""))
            for row in response["findings"]:
                findings.append({**row, **({"pass": focus} if len(args.passes) > 1 else {})})
        complete = len(completed) == len(tasks)
        parsed = {"summary": "\n".join(filter(None, summaries)), "findings": findings}
        if not complete:
            parsed["_partial"] = True
        if len(args.passes) > 1:
            votes = {}
            for f in findings:
                quote = " ".join(f.get("evidence", "").split())
                key = (f["file"], quote, None if quote and crm.is_active(f) else digest(f))
                votes.setdefault(key, []).append(f)
            parsed["comparison"] = [{"file": k[0], "evidence": k[1],
                                     "reports": v, "missing": sorted(set(args.passes)-{r["pass"] for r in v})}
                                    for k, v in votes.items()]
        checks = []
        if args.verify_model:
            from panalysis.engine import verify_logic
            disputed = [f for f in findings if len(args.passes) == 1 or not crm.is_active(f) or any(
                other["missing"] and f in other["reports"] for other in parsed["comparison"])]
            missing = [f for f in disputed if digest(f) not in verified]
            for f, verdict in zip(missing, verify_logic(missing, sources=dict(files))):
                verified[digest(f)] = {"finding": f, "same_model": args.verify_model == self.model, **verdict}
            checks = [verified[digest(f)] for f in disputed]
            rejected = {digest(c["finding"]) for c in checks if c.get("real") is False}
            inconclusive = {digest(c["finding"]): c["reason"] for c in checks if c.get("unverified")}
            parsed["findings"] = [
                dict(f, verification="unverified", reason=inconclusive[digest(f)])
                if digest(f) in inconclusive else f for f in findings if digest(f) not in rejected
            ]
        pending_checks = [i for i, c in enumerate(checks, 1) if c.get("pending")]
        if pending_checks:
            complete = False
            parsed["_partial"] = True
        parsed["unverified_count"] = sum(f.get("verification") == "unverified" for f in parsed["findings"])
        data = {"complete": complete, "parsed": parsed, "run_id": self.id, "checks": checks,
                "parts": {"complete": completed, "total": len(tasks)},
                "pending": [i for i in range(1, len(tasks)+1) if i not in completed]}
        data["pending_checks"] = pending_checks
        data["pending"].extend(f"check-{i}" for i in pending_checks)
        self.result = data
        return 0 if complete else 2

    def finish(self, result, rc):
        args = self.args
        if self.dry:
            return self.preview_data or {}, rc
        if args.command == "batch":
            if not self.batch:
                return {}, rc
            result = self.batch
            result["findings"] = [dict(f, project=r["project"]) for r in self.replies for f in r["findings"]]
            result["complete"] = result.get("coverage", {}).get("complete", False)
            result["requests"] = self.requests
            if result["complete"]:
                # Count a carried answer once, even when it covers several files.
                import review_batch as batch
                artifacts = {r["artifact"] for r in self.replies}
                for project, coverage in result["coverage"]["projects"].items():
                    proofs = {}
                    for label, item in coverage["files"].items():
                        for ref in item.get("fragments", [item]):
                            proofs.setdefault(ref.get("raw_file"), set()).add(label)
                    for artifact, labels in proofs.items():
                        if not artifact or artifact in artifacts or Path(artifact).name != artifact:
                            continue
                        saved = batch.complete_raw_proof(read(batch.state_paths.RAW_DIR / artifact))
                        if saved and saved.get("project") == project:
                            result["findings"].extend(dict(f, project=project, carried=True, planned=saved.get("plan", False))
                                for f in saved["parsed"]["findings"] if f["file"] in labels)
        rows = result.get("parsed", result).get("findings", [])
        stats = count(rows)
        complete = bool(result.get("complete"))
        status = result.get("coverage", {}).get("status") or result.get("status")
        if not status:
            status = "complete" if complete else "failed" if rc == 1 else "partial" if rc else "empty"
        coverage = result.get("coverage", {})
        if (coverage.get("status") == "done" and not coverage.get("files_reviewed")
                and not coverage.get("incomplete_projects") and not coverage.get("not_reviewed")):
            status = "empty"
            result["status"] = status
        if status == "empty":
            rc = 2 if args.on_empty == "fail" else 0
        elif args.incomplete and not complete and rc != 1:
            rc = 2 if args.incomplete == "fail" else (0 if rc == 2 else rc)
        if args.fail_on and any(n and p <= args.fail_on for p, n in stats.items()) and not rc:
            rc = 3
        if not result and (args.format or args.on_empty == "fail"):
            result = {"complete": False, "status": status, "findings": []}
        path = state_paths.RUNS / f"{self.id}.json"
        data = {"schema": 1, "id": self.id, "command": args.command, "started": self.started,
                "server": endpoint(), "model": self.model, "status": status, "exit": rc,
                "requests": self.requests, "projects": self.projects, "counts": stats,
                "resume_key": getattr(self, "resume_key", None),
                "invocation": {k: v for k, v in vars(args).items() if k in {
                    "path", "target", "part", "part_size", "staged", "diff", "passes", "cpp", "write",
                    "model_lang", "lang", "test_file", "document", "changed_lines", "plan", "verify_model",
                    "no_verify", "max_requests", "archives", "fail_on_secret"}},
                "preview_id": getattr(self, "key", None), "replies": self.replies, "result": result,
                "complete": complete, "report": str(path)}
        if args.plan:
            current().HOME.mkdir(parents=True, exist_ok=True)
            from local_reports import make_plan
            data["plan"] = make_plan(data)
            result["plan"] = data["plan"]
        if result:
            result["next"] = continue_command(args, result, self.id)
            result.setdefault("run_id", self.id)
            result["record_id"] = self.id
        if self.projects or result:
            save(path, data)
        if args.format == "sarif":
            return sarif(rows, data), rc
        if args.format == "ci":
            return {k: v for k, v in data.items() if k not in ("replies", "result", "plan")}, rc
        return result, rc
