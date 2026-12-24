"""Read project intent and prior decisions within a fixed character budget."""

from pathlib import Path
import re

from review_runtime import current
from crutils import _markdown_lines, redact
from dataclasses import dataclass, field
import review_config as config

from review_config import INTEGRATED, WIKI_PROJECTS

PROJECT_FILES = ["CLAUDE.md", "AGENTS.md", "FINDINGS.md", "IDEAS.md", "_tasks.md"]
DEFAULT_PER_FILE_CAP = 8_000
# Repeated on every request, so this allocation is reserved before partitioning.
DEFAULT_TOTAL_CAP = 40_000


import review_core as crm
@dataclass
class ContextResult:
    text: str = ""
    stable: list = field(default_factory=list)
    included: list = field(default_factory=list)
    diagnostics: list = field(default_factory=list)
    redactions: dict = field(default_factory=dict)


def _read(p, cap, result, heading=None):
    diagnostics = result.diagnostics
    if p.is_symlink() or crm._review_excluded(p):
        return None
    try:
        text = crm._read_text(p)
    except FileNotFoundError:
        return None
    except OSError as exc:
        diagnostics.append({"file": p.name, "error": type(exc).__name__})
        return None
    if text is None:
        diagnostics.append({"file": p.name, "error": "encoding"})
        return None
    result.redactions[p.name] = redact(text)[1]
    text = config.mask_outbound(text)
    if heading:
        start = None
        for offset, line in _markdown_lines(text):
            match = re.match(r"^(#{1,6})[ \t]+(.*)", line)
            if not match:
                continue
            if start is not None and len(match[1]) <= level:
                text = text[start:offset]
                break
            if start is None and match[2].strip().casefold() == heading.casefold():
                start, level = offset, len(match[1])
        else:
            if start is None:
                diagnostics.append({"file": p.name, "error": "section"})
                return None
            text = text[start:]
    if len(text) > cap:
        diagnostics.append({"file": p.name, "error": "truncated"})
    return text[:cap]


def collect_context(
    project_dir: Path,
    project_name: str,
    vsc_root: Path | None = None,
    per_file_cap: int = DEFAULT_PER_FILE_CAP,
    total_cap: int = DEFAULT_TOTAL_CAP,
) -> ContextResult:
    """Read local documents first, then recent wiki pages in integrated runs.

    The optional workspace root is accepted for compatibility with registered
    jobs. Only the configured wiki may supply external context.
    """
    docs = PROJECT_FILES if INTEGRATED else ["README.md", *PROJECT_FILES]
    result = ContextResult()
    diagnostics = result.diagnostics
    sources = []
    for doc in getattr(current(), "documents", []):
        name, _, section = doc.partition("#")
        p = project_dir / name
        if (Path(name).anchor or p.is_symlink() or p.resolve().is_relative_to(current().HOME) or p.suffix.lower() != ".md" or not p.resolve().is_relative_to(project_dir.resolve())
                or p.resolve() != project_dir.resolve() / name or ".." in Path(name).parts
                or crm._has_excluded_part(Path(name).parts)
                or any(word in p.name.lower() for word in crm.EXCLUDED_NAME_SUBSTRINGS)
                or crm._review_excluded(p) or not p.is_file()):
            raise ValueError(f"Unavailable or excluded document: {name}")
        sources.append((f"DOCUMENT: {doc}", p, section))
    for name in getattr(current(), "test_files", []):
        rel = Path(name)
        p = project_dir / rel
        if (rel.anchor or p.is_symlink() or not p.resolve().is_relative_to(project_dir.resolve())
                or ".." in rel.parts or p.resolve() != project_dir.resolve() / rel
                or p.suffix.lower() not in crm.SOURCE_EXTENSIONS | (crm.CPP if getattr(current(), "cpp", False) else set())
                or crm._has_excluded_part([part for part in rel.parts if part.lower() not in ("tests", "test", "__tests__")])
                or any(word in p.name.lower() for word in crm.EXCLUDED_NAME_SUBSTRINGS)
                or crm._review_excluded(p) or not p.is_file() or p.resolve().is_relative_to(current().HOME)
                or not any(part.lower() in ("tests", "test", "__tests__") for part in rel.parts)):
            raise ValueError(f"Unavailable or excluded test: {name}")
        tracked = crm._git_tracked_paths(project_dir)
        if tracked is not None and p not in tracked:
            raise ValueError(f"Untracked test: {name}")
        sources.append((f"TEST: {name}", p, None))
    sources.extend((f"INTENT: {name}", project_dir / name, None) for name in docs
                   if not any(p == project_dir / name for _, p, _ in sources))
    if INTEGRATED:
        wiki_dir = WIKI_PROJECTS / project_name.lstrip("_")
        if (wiki_dir.resolve().parent == WIKI_PROJECTS.resolve()
                and wiki_dir.is_dir() and not wiki_dir.is_symlink()):
            pages = [p for p in wiki_dir.glob("*.md")
                     if p.name not in ("index.md", "_log.md") and not p.is_symlink()]
            pages.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            sources += [(f"WIKI: {p.name}", p, None) for p in pages]

    sections = []
    left = total_cap
    for label, path, heading in sources:
        available = left - len(label) - 14
        if available <= 0:
            if path.is_file():
                diagnostics.append({"file": path.name, "error": "budget"})
            continue
        txt = _read(path, min(per_file_cap, available), result, heading)
        if not (txt and txt.strip()):
            continue
        section = f"===== {label} =====\n{txt}\n"[:left]
        sections.append(section)
        result.included.append(label)
        if (path.name not in {"FINDINGS.md", "IDEAS.md", "_tasks.md"}
                and not path.name.startswith("architecture-audit-")):
            result.stable.append(section)
        left -= len(section) + 1
    result.text = "\n".join(sections)
    return result


def load_intent_context(*args, **kwargs):
    return collect_context(*args, **kwargs).text


def load_sunset_projects(registry: dict) -> set[str]:
    """Disable feature proposals for projects being retired."""
    return {name for name, meta in registry.get("projects", {}).items()
            if isinstance(meta, dict) and meta.get("analysis_sunset") is True}
