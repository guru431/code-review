#!/usr/bin/env python3
"""Collect review logs and local evidence from projects allowed for pattern mining."""
import posixpath
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from functools import lru_cache
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from review_runtime import StatePaths
from crutils import (atomic_write_text, finding_hash, mask_secrets, mask_structure,
                     project_root_hash)
from review_config import (FEEDBACK_DIR, INTEGRATED, PATTERNS_DIR, PROJECTS_ROOT,
                           REGISTRY as PROJECT_REGISTRY, STATE_DIR, WIKI_PROJECTS, knowledge_allowed)
from review_inputs import run_git, read_projects, strict_json, tr

LOGS_DIR = STATE_DIR / "logs"
DATA_DIR = PATTERNS_DIR / "data"
_PART_RE = re.compile(r"-part\d+of\d+$")
_DATE_IN_NAME = re.compile(r"_(\d{4}-\d{2}-\d{2})(?:_p\d+of\d+)?(?:_[a-f0-9]{12,32})?\.(?:json|log)$")


def runtime_paths(runtime):
    patterns = runtime.home / "patterns"
    return dict(PATTERNS_DIR=patterns, DATA_DIR=patterns / "data", LOGS_DIR=runtime.home / "logs",
                PROJECT_REGISTRY=runtime.registry, WIKI_PROJECTS=runtime.home / "wiki")


state_paths = StatePaths(globals(), runtime_paths)


@lru_cache(maxsize=2)
def _snapshot(path, stamp):
    meta = read_projects(path, optional=True)
    roots = {n: (path.parent / m["path"].replace("\\", "/")).resolve() for n, m in meta.items()}
    return meta, roots


def snapshot():
    try:
        stamp = state_paths.PROJECT_REGISTRY.stat().st_mtime_ns
    except FileNotFoundError:
        stamp = None
    return _snapshot(state_paths.PROJECT_REGISTRY, stamp)


def registered_projects():
    return snapshot()[1]


def permission_snapshot():
    from patterns.store import load
    return snapshot(), load(state_paths.DATA_DIR / "revoked.json", [])


def owner(project, label):
    roots = registered_projects()
    if project not in roots or Path(label).is_absolute() or ".." in Path(label).parts:
        return None
    path = (roots[project] / label).resolve()
    if not path.is_relative_to(roots[project]):
        return None
    matches = [n for n, p in roots.items() if path.is_relative_to(p)]
    depth = max(len(roots[n].parts) for n in matches)
    deepest = [n for n in matches if len(roots[n].parts) == depth]
    if len(deepest) != 1 or not allowed(deepest[0]):
        return None
    return deepest[0]


def nested_projects() -> dict[str, str]:
    registered = {}
    for name, path in registered_projects().items():
        try:
            relative = path.resolve().relative_to(PROJECTS_ROOT.resolve()).as_posix()
        except (OSError, ValueError):
            continue
        if "/" in relative:
            registered[name] = registered[relative] = relative
    return registered


def allowed(project: str) -> bool:
    from patterns.store import load
    root = registered_projects().get(project)
    if root is None and INTEGRATED:
        root = PROJECTS_ROOT / project
    if root and project_root_hash(root) in load(state_paths.DATA_DIR / "revoked.json", []):
        return False
    if not INTEGRATED:
        meta = snapshot()[0].get(project, {})
        return meta.get("allow_patterns") is True and meta.get("privacy") != "private"
    # Nested logs sometimes identify a project by relative path instead of registry ID.
    names = [name for name, relative in nested_projects().items()
             if relative == project and "/" not in name]
    return knowledge_allowed(names[0] if len(names) == 1 else project)


def mining_roots() -> dict[str, str]:
    """Bind a local log to one registered checkout. Ambiguous aliases fail closed."""
    roots = {}
    for name, path in registered_projects().items():
        try:
            fingerprint = project_root_hash(path)
        except (OSError, ValueError, RuntimeError):
            continue
        roots[fingerprint] = name if fingerprint not in roots else ""
    return {fp: name for fp, name in roots.items() if name and allowed(name)}


def normalize_target(target: str) -> str:
    if not isinstance(target, str):
        return ""
    target = target.strip().replace("\\", "/")
    # Absolute paths must never be treated as project names.
    if target.startswith("/") or re.match(r"^[A-Za-z]:", target):
        return ""
    segments = [_PART_RE.sub("", part) for part in target.split("/")]
    if segments[0].startswith("_tmp") or any(s in (".", "..") for s in segments):
        return ""
    registered = nested_projects()
    for end in range(len(segments), 1, -1):
        prefix = "/".join(segments[:end])
        if prefix in registered:
            return registered[prefix]
    return registered.get(segments[0], segments[0])


def parse_line(lines) -> int | None:
    m = re.search(r"\d+", str(lines or ""))
    return int(m[0]) if m and len(m[0]) <= 9 and int(m[0]) > 0 else None


_EXT2PLAT = {
    "py": "python", "pyw": "python", "mjs": "js-ts", "cjs": "js-ts",
    "go": "go", "rs": "rust", "java": "java", "cs": "csharp", "php": "php",
    "swift": "swift", "rb": "ruby", "pl": "perl",
    **{ext: "cpp" for ext in ("c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx")},
    "ps1": "powershell", "psm1": "powershell", "cmd": "powershell", "bat": "powershell",
    "sh": "bash",
    "ts": "js-ts", "tsx": "js-ts", "js": "js-ts", "jsx": "js-ts", "html": "js-ts",
    "vue": "js-ts", "css": "js-ts",
    "json": "config", "yml": "config", "yaml": "config", "sql": "config",
    "ini": "config", "cfg": "config", "toml": "config", "env": "config",
}


def platform_of(file: str) -> str:
    """Unknown languages stay distinct from configuration."""
    m = re.search(r"\.([a-z0-9]+)$", (file or "").lower())
    return _EXT2PLAT.get(m.group(1), "unknown") if m else "unknown"


_ALIAS_BY_SUFFIX = {"-dspro": "dspro", "-kimi": "kimi27", "-minimax": "minimax3",
                    "-dsflash": "dsflash"}
_CRON_DUMP_STEM = re.compile(r"^(.*)_\d{4}-\d{2}-\d{2}(?:_p\d+of\d+(?:_[0-9a-f]{16})?)?\.json$")


def _alias_from_cron_name(name: str, project: str) -> str:
    """Legacy dumps store a model suffix after the entire project name."""
    m = _CRON_DUMP_STEM.match(name)
    safe = project.replace("/", "_").replace("\\", "_")
    if m and project and m.group(1).startswith(safe):
        return _ALIAS_BY_SUFFIX.get(m.group(1)[len(safe):], "glm52")
    return "glm52"


def parse_log(path: Path, *, roots: dict[str, str] | None = None) -> list[dict]:
    path = Path(path)
    try:
        data = strict_json(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return []
    if not isinstance(data, dict):
        return []
    raw_project = data.get("target") or data.get("project") or ""
    if roots is None:
        project = normalize_target(raw_project)
    else:
        project = roots.get(str(data.get("project_root_hash", "")))
    if not project:
        return []
    import review_core as crm
    parsed = data.get("parsed")
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
        # Older scheduled runs only stored a raw model response.
        if "parsed" in data:
            print(f"Skipped rejected reply in {path.name}", file=sys.stderr)
            return []
        raw = data.get("raw_content")
        if not isinstance(raw, str) or not raw:
            return []
        parsed = crm.parse_findings(raw, validate_review=True)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
            return []
    spec = data.get("spec")
    model = spec.get("model") if isinstance(spec, dict) else None
    if not model and not INTEGRATED:
        model = (spec.get("role") if isinstance(spec, dict) else None) or data.get("role")
    model = (model or data.get("alias")
             or (_alias_from_cron_name(path.name, raw_project)
                 if path.parent.name == "code-review-cron_raw" and isinstance(raw_project, str)
                 else "unknown"))
    if not isinstance(model, str):
        model = "unknown"
    ts = str(data.get("timestamp") or "")
    dates = _DATE_IN_NAME.findall(path.name)
    ts = ts or (dates[-1] if dates else "")
    out = []
    for rf in parsed["findings"]:
        if not crm.valid_review_finding(rf) or not crm.is_active(rf):
            continue
        label = posixpath.normpath(rf["file"].removesuffix(" [index]").replace("\\", "/"))
        project_name = owner(project, label) if roots is not None else project
        if not project_name:
            continue
        if roots is not None:
            reg = registered_projects()
            resolved = (reg[project] / label).resolve()
            if crm._review_excluded(resolved):
                continue
            label = resolved.relative_to(reg[project_name]).as_posix()
        fingerprint = data.get("project_root_hash", "")
        if roots is not None:
            fingerprint = project_root_hash(reg[project_name])
        elif INTEGRATED:
            base = registered_projects().get(project_name, PROJECTS_ROOT / project_name)
            fingerprint = project_root_hash(base)
            if crm._review_excluded(base / label.removeprefix(project_name + "/")):
                continue
        out.append({
            "project": project_name,
            "project_root_hash": fingerprint if (roots is not None or INTEGRATED) else "",
            "file": label,
            "line": parse_line(rf.get("lines")),
            "severity": str(rf.get("severity") or "").strip() or "P3",
            "category": str(rf.get("category") or "").strip().lower() or "bug",
            "description": (rf.get("description") or "").strip(),
            "suggestion": str(rf.get("suggestion") or "").strip(),
            "model": model,
            "date": ts[:10], "timestamp": ts,
        })
    if len(out) != len(parsed["findings"]):
        print(f"Rejected {len(parsed['findings'])-len(out)} rows in {path.name}", file=sys.stderr)
    return out


def collect(logs_dir: Path, since_days: int, now: datetime | None = None, *,
            for_mining: bool = False) -> list[dict]:
    roots = mining_roots() if for_mining and not INTEGRATED else None
    if since_days < 0:
        raise ValueError("--since must be non-negative")
    cutoff = (now or datetime.now()).timestamp() - since_days * 86400
    seen: set[tuple[str, str, str]] = set()
    out: list[dict] = []
    # Include interactive and scheduled runs but skip diagnostic dumps.
    sources = (sorted(Path(logs_dir).glob("multi-review_*.log"))
               + sorted(p for p in (Path(logs_dir) / "code-review-cron_raw").glob("*.json")
                        if not p.name.endswith(".unanswered.json")))
    for p in sources:
        for f in parse_log(p, roots=roots):
            try:
                event = datetime.fromisoformat(f["timestamp"]).timestamp()
                if event < cutoff:
                    continue
            except (ValueError, OverflowError, OSError):
                continue
            key = (f["project"], f["model"], finding_hash(f))
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
    return out


def build_stats(findings: list[dict]) -> dict:
    return {
        "total": len(findings),
        "by_category": dict(Counter(f.get("category", "bug") for f in findings)),
        "by_project": dict(Counter(f["project"] for f in findings)),
        "by_model": dict(Counter(f.get("model", "unknown") for f in findings)),
    }


def parse_removed_blocks(diff_text: str) -> list[str]:
    """Return removed level-two Markdown sections from a Git patch."""
    from crutils import split_findings_blocks
    blocks = []
    for patch in re.split(r"(?m)^(?:diff --git |@@).*?$", diff_text):
        old, removed = [], set()
        offset = 0
        for line in patch.splitlines():
            if line.startswith(("--- ", "+++ ")) or not line.startswith(("-", " ")):
                continue
            if line.startswith("-## "):
                removed.add(offset)
            old.append(line[1:] + "\n")
            offset += len(line)
        head, sections = split_findings_blocks("".join(old))
        offset = len(head)
        for section in sections:
            if offset in removed:
                blocks.append(section.rstrip())
            offset += len(section)
    return blocks


def fix_id(record):
    return finding_hash({"file": (record.get("project_root_hash") or "") + record["commit"],
                         "description": record["title"]})


def build_fixed_corpus(since_days=180) -> list[dict]:
    import review_core as crm
    from crutils import _closed_disposition
    corpus: list[dict] = []
    permitted = set(mining_roots().values()) if not INTEGRATED else None
    for name, d in registered_projects().items():
        if (permitted is not None and name not in permitted) or not allowed(name):
            continue
        if (not (d / ".git").exists() or crm._review_excluded(d / "FINDINGS.md")
                or crm._review_excluded(d / "FINDINGS-archive.md")
                or any(other != d and other.is_relative_to(d) and not allowed(key)
                       for key, other in registered_projects().items())):
            continue
        try:
            r = run_git(d, "log", f"--since={since_days} days ago", "--format=commit %H",
                        "-p", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "-U1000000",
                        "--", "FINDINGS.md", "FINDINGS-archive.md", timeout=90, decode_stdout="replace")
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode:
            continue
        for patch in re.split(r"(?m)(?=^commit [a-f0-9]{40,64}$)", r.stdout):
            commit = re.match(r"commit ([a-f0-9]{40,64})", patch)
            sections = re.split(r"(?m)(?=^diff --git )", patch)
            def is_archive(section):
                return re.match(r"^diff --git (?:[^/ ]+/)?FINDINGS-archive\.md ", section)
            archived = {line[4:].strip() for section in sections if is_archive(section)
                        for line in section.splitlines() if line.startswith(("+## ", " ## "))}
            changes = "\n".join(section for section in sections if not is_archive(section))
            for block in parse_removed_blocks(changes):
                b = mask_secrets(block)
                title = b.splitlines()[0].lstrip("# ").strip()
                status = "removed"
                if _closed_disposition(block) == "archive":
                    status = "declined"
                elif block.splitlines()[0][3:].strip() in archived:
                    status = "archived"
                elif re.search(r"(?m)^\+## ", changes):
                    status = "edited"
                corpus.append({"source": "findings-git", "project": name,
                               "project_root_hash": project_root_hash(d),
                               "commit": commit[1] if commit else "", "status": status,
                               "title": title, "text": b[:600]})
    if not INTEGRATED:
        return corpus
    for p in state_paths.WIKI_PROJECTS.glob("*/incident-*.md"):
        if not allowed(p.parent.name):
            continue
        txt = mask_secrets(p.read_text(encoding="utf-8", errors="replace"))
        txt = re.sub(r"\A---\n.*?\n---\n\s*", "", txt, flags=re.S)
        project = registered_projects().get(p.parent.name, PROJECTS_ROOT / p.parent.name)
        corpus.append({"source": "incident", "project": p.parent.name, "project_root_hash": project_root_hash(project),
                       "title": (txt.splitlines()[0].lstrip("# ").strip() if txt else p.stem),
                       "text": txt[:400]})
    if FEEDBACK_DIR is None:
        return corpus
    for p in FEEDBACK_DIR.glob("feedback_*.md"):
        txt = mask_secrets(p.read_text(encoding="utf-8", errors="replace"))
        corpus.append({"source": "feedback", "project": "global",
                       "title": (txt.splitlines()[0].lstrip("# ").strip() if txt else p.stem),
                       "text": txt[:400]})
    return corpus


def write_dataset(findings, fixed, stats, data_dir: Path) -> None:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    fl = "\n".join(json.dumps(mask_structure(f), ensure_ascii=False) for f in findings)
    atomic_write_text(data_dir / "findings.jsonl", fl + ("\n" if fl else ""))
    cl = "\n".join(json.dumps(mask_structure(c), ensure_ascii=False) for c in fixed)
    atomic_write_text(data_dir / "fixed_corpus.jsonl", cl + ("\n" if cl else ""))
    atomic_write_text(data_dir / "stats.json", json.dumps(mask_structure(stats), ensure_ascii=False, indent=2))


def main(argv=None) -> int:
    from review import pattern_args
    args = pattern_args("extract", argv)
    read_projects(state_paths.PROJECT_REGISTRY)
    findings = [f for f in collect(state_paths.LOGS_DIR, args.since, for_mining=True) if allowed(f["project"])]
    fixed = build_fixed_corpus(args.since)
    stats = build_stats(findings)
    write_dataset(findings, fixed, stats, state_paths.DATA_DIR)
    git_fixed = sum(1 for c in fixed if c["source"] == "findings-git")
    print(f"findings={stats['total']} fixed_total={len(fixed)} "
          f"(findings-git={git_fixed}) → {state_paths.DATA_DIR}", file=sys.stderr)
    if git_fixed == 0:
        print("No matching Git history. Promotion may need more than one model family.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
