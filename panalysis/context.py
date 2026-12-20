"""Read project intent and prior decisions within a fixed character budget."""

from pathlib import Path

from review_config import INTEGRATED, WIKI_PROJECTS

PROJECT_FILES = ["CLAUDE.md", "AGENTS.md", "FINDINGS.md", "IDEAS.md", "_tasks.md"]
DEFAULT_PER_FILE_CAP = 8_000
# Repeated on every request, so this allocation is reserved before partitioning.
DEFAULT_TOTAL_CAP = 40_000


def _read(p: Path, cap: int) -> str | None:
    try:
        if p.is_symlink() or not p.is_file():
            return None
        with p.open(encoding="utf-8") as stream:
            return stream.read(cap)
    except (OSError, UnicodeDecodeError):
        return None


def load_intent_context(
    project_dir: Path,
    project_name: str,
    vsc_root: Path | None = None,
    per_file_cap: int = DEFAULT_PER_FILE_CAP,
    total_cap: int = DEFAULT_TOTAL_CAP,
) -> str:
    """Read local documents first, then recent wiki pages in integrated runs.

    The optional workspace root is accepted for compatibility with registered
    jobs. Only the configured wiki may supply external context.
    """
    docs = PROJECT_FILES if INTEGRATED else ["README.md", *PROJECT_FILES]
    sources = [(f"INTENT: {name}", project_dir / name) for name in docs]
    if INTEGRATED:
        wiki_dir = WIKI_PROJECTS / project_name.lstrip("_")
        if (wiki_dir.resolve().parent == WIKI_PROJECTS.resolve()
                and wiki_dir.is_dir() and not wiki_dir.is_symlink()):
            pages = [p for p in wiki_dir.glob("*.md")
                     if p.name not in ("index.md", "_log.md") and not p.is_symlink()]
            pages.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            sources += [(f"WIKI: {p.name}", p) for p in pages]

    sections = []
    left = total_cap
    for label, path in sources:
        if left <= 0:
            break
        txt = _read(path, min(per_file_cap, left))
        if not (txt and txt.strip()):
            continue
        section = f"===== {label} =====\n{txt}\n"[:left]
        sections.append(section)
        left -= len(section) + 1
    return "\n".join(sections)


def load_sunset_projects(registry: dict) -> set[str]:
    """Disable feature proposals for projects being retired."""
    return {name for name, meta in registry.get("projects", {}).items()
            if isinstance(meta, dict) and meta.get("analysis_sunset")}
