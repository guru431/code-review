#!/usr/bin/env python3
"""Collect review logs and local evidence from projects allowed for pattern mining."""
import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crutils import (atomic_write_text, finding_hash, mask_secrets, mask_structure,
                     project_root_hash, registry_path)
from review_config import (FEEDBACK_DIR, INTEGRATED, PATTERNS_DIR, PROJECTS_ROOT,
                           REGISTRY as PROJECT_REGISTRY, STATE_DIR, WIKI_PROJECTS, knowledge_allowed)

LOGS_DIR = STATE_DIR / "logs"
DATA_DIR = PATTERNS_DIR / "data"
_PART_RE = re.compile(r"-part\d+of\d+$")
_DATE_IN_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})")


def registered_projects() -> dict[str, Path]:
    try:
        projects = json.loads(PROJECT_REGISTRY.read_text(encoding="utf-8"))["projects"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    registered = {}
    for name, meta in projects.items() if isinstance(projects, dict) else ():
        path = meta.get("path") if isinstance(meta, dict) else None
        if isinstance(path, str) and path.strip():
            registered[name] = registry_path(path)
    return registered


@lru_cache(maxsize=1)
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
    if not INTEGRATED:
        return knowledge_allowed(project)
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
    return {fp: name for fp, name in roots.items() if name and knowledge_allowed(name)}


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
    return int(m.group(0)) if m else None


_EXT2PLAT = {
    "py": "python",
    "ps1": "powershell", "psm1": "powershell", "cmd": "powershell", "bat": "powershell",
    "sh": "bash",
    "ts": "js-ts", "tsx": "js-ts", "js": "js-ts", "jsx": "js-ts", "html": "js-ts",
    "vue": "js-ts", "css": "js-ts",
    "json": "config", "yml": "config", "yaml": "config", "sql": "config",
    "ini": "config", "cfg": "config", "toml": "config", "env": "config",
}


def platform_of(file: str) -> str:
    """Group unrecognized file types with configuration files."""
    m = re.search(r"\.([a-z0-9]+)$", (file or "").lower())
    return _EXT2PLAT.get(m.group(1), "config") if m else "config"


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
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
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
    parsed = data.get("parsed")
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
        # Older scheduled runs only stored a raw model response.
        raw = data.get("raw_content")
        if not isinstance(raw, str) or not raw:
            return []
        from importlib import import_module
        crm = import_module("code-review-multi")
        parsed = crm.parse_findings(raw)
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
    date = ts[:10] if len(ts) >= 10 else ""
    if not date:
        m = _DATE_IN_NAME.search(Path(path).name)
        date = m.group(1) if m else ""
    out = []
    for rf in parsed["findings"]:
        if not isinstance(rf, dict) or not isinstance(rf.get("description"), str):
            continue
        out.append({
            "project": project,
            "file": str(rf.get("file") or "").lstrip("./").strip(),
            "line": parse_line(rf.get("lines")),
            "severity": str(rf.get("severity") or "").strip() or "P3",
            "category": str(rf.get("category") or "").strip().lower() or "bug",
            "description": (rf.get("description") or "").strip(),
            "suggestion": str(rf.get("suggestion") or "").strip(),
            "model": model,
            "date": date,
        })
    return out


def collect(logs_dir: Path, since_days: int, now: datetime | None = None, *,
            for_mining: bool = False) -> list[dict]:
    roots = mining_roots() if for_mining and not INTEGRATED else None
    cutoff = (now or datetime.now()) - timedelta(days=since_days)
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    # Include interactive and scheduled runs but skip diagnostic dumps.
    sources = (sorted(Path(logs_dir).glob("multi-review_*.log"))
               + sorted(p for p in (Path(logs_dir) / "code-review-cron_raw").glob("*.json")
                        if not p.name.endswith(".unanswered.json")))
    for p in sources:
        m = _DATE_IN_NAME.search(p.name)
        if m:
            try:
                if datetime.strptime(m.group(1), "%Y-%m-%d") < cutoff:
                    continue
            except ValueError:
                pass
        for f in parse_log(p, roots=roots):
            key = (f["project"], f["model"], finding_hash(f))
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
    return out


def build_stats(findings: list[dict]) -> dict:
    return {
        "total": len(findings),
        "by_category": dict(Counter(f["category"] for f in findings)),
        "by_project": dict(Counter(f["project"] for f in findings)),
        "by_model": dict(Counter(f["model"] for f in findings)),
    }


def parse_removed_blocks(diff_text: str) -> list[str]:
    """Return removed level-two Markdown sections from a Git patch."""
    blocks, cur = [], None
    for line in diff_text.splitlines():
        if line.startswith("-## "):
            if cur is not None:
                blocks.append("\n".join(cur))
            cur = [line[1:]]
        elif cur is not None and line.startswith("-"):
            cur.append(line[1:])
        elif cur is not None:
            blocks.append("\n".join(cur))
            cur = None
    if cur is not None:
        blocks.append("\n".join(cur))
    return blocks


def build_fixed_corpus() -> list[dict]:
    corpus: list[dict] = []
    permitted = set(mining_roots().values()) if not INTEGRATED else None
    for name, d in registered_projects().items():
        if (permitted is not None and name not in permitted) or not knowledge_allowed(name):
            continue
        if not (d / ".git").exists():
            continue
        try:
            r = subprocess.run(["git", "-C", str(d), "log", "-p", "--no-ext-diff",
                                "--no-textconv", "--", "FINDINGS.md"],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=90)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode:
            continue
        for b in parse_removed_blocks(r.stdout):
            b = mask_secrets(b)  # Redact before extracting the title or truncating.
            title = b.splitlines()[0].lstrip("# ").strip()
            corpus.append({"source": "findings-git", "project": name,
                           "title": title, "text": b[:600]})
    if not INTEGRATED:
        return corpus
    for p in WIKI_PROJECTS.glob("*/incident-*.md"):
        if not knowledge_allowed(p.parent.name):
            continue
        txt = mask_secrets(p.read_text(encoding="utf-8", errors="replace"))
        txt = re.sub(r"\A---\n.*?\n---\n\s*", "", txt, flags=re.S)
        corpus.append({"source": "incident", "project": p.parent.name,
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
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--since", type=int, default=60)
    args = ap.parse_args(argv)
    findings = [f for f in collect(LOGS_DIR, args.since, for_mining=True) if allowed(f["project"])]
    fixed = build_fixed_corpus()
    stats = build_stats(findings)
    write_dataset(findings, fixed, stats, DATA_DIR)
    git_fixed = sum(1 for c in fixed if c["source"] == "findings-git")
    print(f"findings={stats['total']} fixed_total={len(fixed)} "
          f"(findings-git={git_fixed}) → {DATA_DIR}", file=sys.stderr)
    if git_fixed == 0:
        print("No matching Git history. Promotion may need more than one model family.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
