"""Local request previews, immutable run records and standalone review execution."""
import hashlib
import json
import subprocess
import re
import sys
import uuid
from collections import Counter
from datetime import datetime
from importlib import import_module
from pathlib import Path
from urllib.parse import urlsplit

import review_config as config
from crutils import (atomic_write_text, greedy_partition, mask_secrets,
                     mask_structure, project_root_hash, MAX_CHARS_PER_PART)
from source_chunks import source_path

crm = import_module("code-review-multi")
RUNS = config.HOME / "runs"


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def read(path):
    return config.strict_json(path.read_text(encoding="utf-8"))


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False))


def endpoint():
    dest = urlsplit(config.GATEWAY_BASE_URL)
    if dest.username is not None or dest.query or dest.fragment:
        raise ValueError("Invalid CODE_REVIEW_BASE_URL")
    return config.GATEWAY_BASE_URL


def count(rows):
    return {p: sum(f.get("severity", "P3") == p for f in rows) for p in ("P1", "P2", "P3")}


def continue_command(args, result, record_id):
    cmd = ["python", "review.py", "--home", str(config.HOME)]
    if config.REGISTRY.is_file():
        cmd += ["--registry", str(config.REGISTRY)]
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
        cmd += ["--lang", args.lang, "--model-lang", config.language, args.command]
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
            cmd += [args.target, "--resume"]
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
    return subprocess.list2cmdline(cmd)


def load_run(run_id):
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Invalid run ID")
    return read(RUNS / f"{run_id}.json")


def history():
    for path in sorted(RUNS.glob("*.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True):
        if not path.is_symlink() and re.fullmatch(r"[a-f0-9]{32}", path.stem):
            yield read(path)


class Session:
    def __init__(self, args):
        self.args = args
        self.id = uuid.uuid4().hex
        self.model = config.MODELS[config.MODEL]["role"]
        self.dry = args.dry_run or args.show_request or args.explain_selection is not None or args.save_preview
        self.planning = False
        self.limit, self.requests = args.max_requests, 0
        self.projects, self.sources, self.systems = {}, {}, {}
        self.inputs = {"server": digest(endpoint()), "model": digest(self.model),
                       "verifier": digest(args.verify_model or self.model),
                       "command": args.command, "limit": self.limit, "plan": args.plan}
        self.bodies, self.replies, self.batch = [], [], {}
        self.allowed = set()
        self.verify = False
        self.preview_data = None
        self.started = datetime.now().isoformat(timespec="microseconds")
        self.ready = False

    def prepare(self, name, path, files, messages, docs, output, verify=False):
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
            body = crm.request_body(config.MODELS[config.MODEL], system, user)
            wire = digest(body)
            self.allowed.add(wire)
            self.inputs[f"{name}/request-{i}"] = wire
            self.bodies.append(body)
            sizes.append(sum(len(m["content"]) for m in body["messages"]))
            if "## Recurring patterns" in system:
                extra.add("known-antipatterns.md")
            if "adjudication denylist" in system:
                for file in ("FINDINGS-archive.md", "IDEAS-archive.md"):
                    target = path / file
                    if (file.startswith("FINDINGS") or self.args.command == "analyze") and (
                            target.is_file() and not target.is_symlink() and not crm._review_excluded(target)):
                        extra.add(file)
                if self.args.command != "analyze" and crm._solution_titles(name, path):
                    extra.add("wiki/solution-*.md")
        excluded = {Path(p).relative_to(path).as_posix(): why for p, why in crm.selection.items()
                    if Path(p).is_relative_to(path)}
        self.projects[name] = {
            "root": str(path), "files": [p for p, _ in files],
            "characters": sum(len(t) for _, t in files),
            "masked_characters": sum(len(mask_secrets(t)) for _, t in files),
            "versions": {p: digest(t) for p, t in files}, "documents": sorted(extra),
            "parts": len(messages), "part_characters": sizes, "write": output,
            "excluded": dict(Counter(excluded.values())), "nested_skipped": list(crm.nested_roots),
            "unmerged": list(crm.unmerged)}
        if self.args.explain_selection is not None:
            query = self.args.explain_selection.replace("\\", "/").removeprefix("./")
            self.projects[name]["selection"] = (excluded if not query else
                {query: "selected" if query in dict(files) else excluded.get(query, "outside_selection")})
        crm.selection.clear()
        crm.nested_roots.clear()
        crm.unmerged.clear()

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
        if expected and expected != key:
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("Invalid preview ID")
            previous = config.HOME / "previews" / (expected + ".json")
            old = read(previous) if previous.is_file() else {}
            changed = [item for item in sorted(old.keys() | self.inputs.keys())
                       if old.get(item) != self.inputs.get(item)]
            raise ValueError("Preview changed. Run --dry-run again. " + ", ".join(changed))
        if self.args.save_preview:
            save(config.HOME / "previews" / (key + ".json"), self.inputs)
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
            data["max_parts"] = import_module("code-review-cron").MAX_PARTS or None
        if self.args.command == "review":
            data.update(source=crm.versions, deleted=crm.deletions, changed_lines=crm.changes,
                        passes=self.args.passes)
        self.preview_data = data
        print(json.dumps(data, ensure_ascii=False))
        return True

    def add_reply(self, project, part, response):
        self.replies.append(mask_structure({"project": project, "part": part,
            "complete": not response.get("partial", False),
            "artifact": response.get("artifact"),
            "raw_content": response.get("raw_content"), "findings": response.get("findings", [])}))

    def review(self):
        args = self.args
        if args.staged or args.diff is not None:
            root, files = crm.collect_diff_files(args.diff, staged=args.staged)
        else:
            root = Path(args.path or ".").resolve()
            if not root.is_dir():
                raise ValueError("Unknown directory")
            files = crm.partition(crm.collect_files(root), args.part)
        name = root.name
        groups = greedy_partition(files, args.part_size or MAX_CHARS_PER_PART)
        tasks = []
        for part in groups:
            system = crm.effective_system_prompt(root, name, [source_path(r) for r, _ in part])
            for focus in args.passes:
                instruction = "" if focus == "general" else (
                    f"\nReview independently for {focus}. Include reproduction and possible objection per finding.")
                tasks.append((part, focus, system + instruction, crm.build_user_message(part)))
        self.prepare(name, root, files, [(s, u) for _, _, s, u in tasks], [], "private", bool(args.verify_model))
        if self.preview():
            return 0
        if not tasks:
            return 0
        previous = {}
        if args.resume:
            saved = load_run(args.resume)
            if saved["preview_id"] != self.key:
                raise ValueError("Cannot resume after an input change")
            previous = {r["part"]: r for r in saved["replies"] if r["complete"]}
        findings, summaries, completed = [], [], []
        for i, (part, focus, system, user) in enumerate(tasks, 1):
            if i in previous:
                response = previous[i]
            else:
                try:
                    result = crm.call_gateway(config.MODELS[config.MODEL], system, user)
                    choice = result["response"]["choices"][0]
                    content = choice["message"]["content"]
                    parsed = crm.parse_findings(content, validate_review=True, files=part) or {}
                    complete = (choice.get("finish_reason") == "stop" and "findings" in parsed
                                and not parsed.get("_partial"))
                    response = mask_structure({"project": name, "part": i, "pass": focus,
                        "complete": complete, "raw_content": content,
                        "findings": parsed.get("findings", []), "summary": parsed.get("summary", "")})
                    log = {**response, "alias": config.MODEL, "role": self.model, "target": name,
                           "project_root_hash": project_root_hash(root), "timestamp": self.started,
                           "run_id": self.id, "finish_reason": choice.get("finish_reason"),
                           "parsed": mask_structure(parsed) if parsed else None}
                    save(crm.LOG_DIR / f"multi-review_{self.id}_{i}.log", log)
                except crm.RequestLimit:
                    break
                except (KeyError, IndexError, TypeError, AttributeError):
                    response = {"project": name, "part": i, "complete": False, "pass": focus,
                                "findings": [], "reason": "invalid_envelope"}
                except (crm.RateLimited, OSError, ValueError) as exc:
                    print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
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
                votes.setdefault((f["file"], f.get("evidence")), []).append(f)
            parsed["comparison"] = [{"file": k[0], "evidence": k[1],
                                     "reports": v, "missing": sorted(set(args.passes)-{r["pass"] for r in v})}
                                    for k, v in votes.items()]
        checks = []
        if args.verify_model:
            from panalysis.engine import verify_logic
            disputed = [f for f in findings if len(args.passes) == 1 or any(
                other["missing"] and f in other["reports"] for other in parsed["comparison"])]
            for f, verdict in zip(disputed, verify_logic(disputed, sources=dict(files))):
                checks.append({"finding": f, "same_model": args.verify_model == self.model, **verdict})
                if verdict.get("pending"):
                    complete = False
        data = {"complete": complete, "parsed": parsed, "run_id": self.id, "checks": checks,
                "parts": {"complete": completed, "total": len(tasks)},
                "pending": [i for i in range(1, len(tasks)+1) if i not in completed]}
        print(json.dumps(data, ensure_ascii=False))
        return 0 if complete else 2

    def finish(self, result, rc):
        args = self.args
        if self.dry:
            return result, rc
        if args.command == "batch":
            result = self.batch
            result["findings"] = [dict(f, project=r["project"]) for r in self.replies for f in r["findings"]]
            result["complete"] = result.get("coverage", {}).get("complete", False)
            result["requests"] = self.requests
            if result["complete"]:
                # Count a carried answer once, even when it covers several files.
                batch = import_module("code-review-cron")
                current = {r["artifact"] for r in self.replies}
                for project, coverage in result["coverage"]["projects"].items():
                    proofs = {}
                    for label, item in coverage["files"].items():
                        for ref in item.get("fragments", [item]):
                            proofs.setdefault(ref.get("raw_file"), set()).add(label)
                    for artifact, labels in proofs.items():
                        if not artifact or artifact in current or Path(artifact).name != artifact:
                            continue
                        saved = batch.complete_raw_proof(read(batch.RAW_DIR / artifact))
                        if saved and saved.get("project") == project:
                            result["findings"].extend(dict(f, project=project, carried=True)
                                for f in saved["parsed"]["findings"] if f["file"] in labels)
        rows = result.get("parsed", result).get("findings", [])
        stats = count(rows)
        complete = bool(result.get("complete"))
        status = result.get("coverage", {}).get("status") or result.get("status")
        if not status:
            status = "complete" if complete else "failed" if rc == 1 else "partial" if rc else "empty"
        if args.incomplete and not complete and rc != 1:
            rc = 2 if args.incomplete == "fail" else (0 if rc == 2 else rc)
        if args.fail_on and any(n and p <= args.fail_on for p, n in stats.items()) and not rc:
            rc = 3
        if not result and args.format:
            result = {"complete": False, "status": status, "findings": []}
        path = RUNS / f"{self.id}.json"
        data = {"schema": 1, "id": self.id, "command": args.command, "started": self.started,
                "server": endpoint(), "model": self.model, "status": status, "exit": rc,
                "requests": self.requests, "projects": self.projects, "counts": stats,
                "preview_id": getattr(self, "key", None), "replies": self.replies, "result": result,
                "complete": complete, "report": str(path)}
        if args.plan:
            config.HOME.mkdir(parents=True, exist_ok=True)
            from local_reports import make_plan
            data["plan"] = make_plan(data)
            result["plan"] = data["plan"]
        if result:
            result["next"] = continue_command(args, result, self.id)
            result.setdefault("run_id", self.id)
            result["record_id"] = self.id
        if self.projects or result:
            save(path, data)
        if args.format == "ci":
            return {k: v for k, v in data.items() if k not in ("replies", "result", "plan")}, rc
        return result, rc
