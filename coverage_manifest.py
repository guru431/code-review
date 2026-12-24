"""Track coverage by input digest. A sliced file counts only after all its fragments pass."""
import hashlib
import json

from source_chunks import slice_info

DIGEST_CHARS = 12


def file_digest(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()[:DIGEST_CHARS]


def part_input(plan: str, part: int, total: int, files: list) -> dict:
    payload = json.dumps(files, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return {"plan": plan, "part": part, "of": total,
            "sha256": hashlib.sha256(payload).hexdigest()}


def _cov(entry: dict) -> dict:
    return entry.setdefault("coverage", {"files_total": 0, "parts": {}})


def start_project(entry: dict, files_total: int) -> None:
    _cov(entry)["files_total"] = files_total


def record_part(entry: dict, part_n: int, files: list, date: str,
                raw_file: str | None = None, review_input: dict | None = None) -> None:
    _cov(entry)["parts"][str(part_n)] = {
        "date": date,
        "files": {rel: file_digest(content) for rel, content in files},
    }
    if raw_file:
        _cov(entry)["parts"][str(part_n)]["raw_file"] = raw_file
    if review_input:
        _cov(entry)["parts"][str(part_n)]["review_input"] = review_input


def project_manifest(entry: dict) -> dict:
    # A repair carries only files whose proof and input version were both checked.
    cov = entry.get("coverage") or {"files_total": 0, "parts": {}}
    files: dict = dict(entry.get("carried_files", {}))
    slices: dict = {}
    for part_n, rec in sorted(cov["parts"].items(), key=lambda kv: int(kv[0])):
        proof = {"part": int(part_n), "date": rec["date"]}
        for key in ("project_root_hash", "review_output"):
            if key in entry:
                proof[key] = entry[key]
        if rec.get("raw_file"):
            proof["raw_file"] = rec["raw_file"]
        if rec.get("review_input"):
            proof["review_input"] = rec["review_input"]
        for rel, sha in rec["files"].items():
            info = slice_info(rel)
            if info:
                path, start, end, total, full_sha, _ = info
                slices.setdefault((path, total, full_sha), []).append(
                    (start, end, proof))
            else:
                files[rel] = {"sha256": sha, **proof}
    # Never combine fragments from different versions into a complete proof.
    for (path, total, sha), chunks in slices.items():
        end = 0
        for start, stop, _ in sorted(chunks, key=lambda item: item[0]):
            if start > end or stop <= start or stop > total:
                end = -1
                break
            end = max(end, stop)
        if total > 0 and end == total:
            refs = [ref for _, _, ref in chunks]
            files[path] = {"sha256": sha, **refs[-1], "fragments": refs}
    return {
        "sig": entry.get("sig"),
        "parts": {"reviewed": len(cov["parts"]), "total": entry.get("n_parts", 0)},
        "missing": [r for i, labels in entry.get("planned", {}).items()
                    if i not in cov["parts"] for r in labels],
        "previous": len(entry.get("carried_files", {})),
        "files_total": cov.get("files_total", 0),
        "files": files,
    }


def run_manifest(state: dict, date: str, provider: str, status: str,
                 remaining: list) -> dict:
    projects: dict = {}
    parts_reviewed = parts_total = files_reviewed = 0
    for name in state.get("queue", []):
        entry = (state.get("projects") or {}).get(name)
        p = project_manifest(entry) if entry else {
            "sig": None, "parts": {"reviewed": 0, "total": 0},
            "files_total": 0, "files": {},
        }
        if name in (state.get("skipped") or {}):
            p["skipped"] = state["skipped"][name]
        if name in (state.get("errors") or {}):
            p["error"] = state["errors"][name]
        p["known"] = entry is not None or p.get("skipped") == "no production files"
        p.setdefault("missing", [])
        p.setdefault("previous", 0)
        p["reviewed_now"] = len(p["files"]) - p["previous"]
        p["started"] = (entry or {}).get("parts_started", 0)
        p["status"] = ("skipped" if "skipped" in p else "error" if "error" in p
                       else "pending" if name in remaining else "done")
        p["stats"] = (entry or {}).get("stats", {})
        projects[name] = p
        parts_reviewed += p["parts"]["reviewed"]
        parts_total += p["parts"]["total"]
        files_reviewed += len(p["files"])
    incomplete = [name for name, p in projects.items()
                  if p.get("error") or p["parts"]["reviewed"] != p["parts"]["total"]
                  or len(p["files"]) != p["files_total"]
                  or p.get("skipped") not in (None, "not-code", "no production files")
                  or (state.get("projects", {}).get(name) or {}).get("unanswered")]
    return {
        "date": date,
        "provider": provider,
        "status": status,
        "complete": status == "done" and not remaining and not incomplete and files_reviewed > 0,
        "parts": {"reviewed": parts_reviewed, "total": parts_total},
        "files_reviewed": files_reviewed,
        "not_reviewed": list(remaining),
        "incomplete_projects": incomplete,
        "projects": projects,
    }
