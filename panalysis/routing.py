"""Route verified logic, optimizations, ideas and architecture notes."""

import json
import re
from datetime import datetime
from pathlib import Path

from crutils import (_under_findings_lock, atomic_write_text, existing_finding_hashes,
                     finding_hash, findings_header, first_section_offset,
                     ideas_header, mask_secrets, split_findings_blocks)

_first_section_offset = first_section_offset


def _mask(text: str) -> str:
    return mask_secrets(" ".join((text or "").splitlines()))


def _idea_key(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())[:160]


_IDEA_WHAT_RE = re.compile(r"(?m)^\*\*(?:Что|What):\*\*\s*(.+)$")


def idea_keys(text: str) -> set[str]:
    """Match both headings and the original idea text, including legacy labels."""
    keys: set[str] = set()
    _, blocks = split_findings_blocks(text)
    for b in blocks:
        head = b.splitlines()[0]
        if "·" in head:
            keys.add(_idea_key(head.split("·", 1)[1]))
        m = _IDEA_WHAT_RE.search(b)
        if m:
            keys.add(_idea_key(m.group(1)))
    return keys


@_under_findings_lock
def append_ideas_md(project_dir: Path, project_name: str, features: list[dict], date: str) -> None:
    if not features:
        return
    f = project_dir / "IDEAS.md"
    if f.is_symlink():
        raise ValueError("refusing to update linked IDEAS.md")
    header = ideas_header(project_name)
    existing_text = f.read_text(encoding="utf-8") if f.exists() else ""
    known = idea_keys(existing_text)
    entries = []
    for x in features:
        desc = _mask(x.get("description", "").strip())
        sug = _mask(x.get("suggestion", "").strip())
        pain = _mask(x.get("pain", "").strip())
        head = desc[:60] + ("..." if len(desc) > 60 else "")
        if _idea_key(desc) in known or _idea_key(head) in known:
            continue
        known.add(_idea_key(desc))
        entries.append(
            f"## {date} · {head}\n"
            f"**Pain:** {pain}\n"
            f"**Proposal:** {sug}\n"
            f"**What:** {desc}\n"
            f"**Status:** proposed\n\n"
        )
    if not entries:
        return
    existing = existing_text or header
    if not existing.startswith("# Ideas — "):
        existing = header + existing
    off = _first_section_offset(existing)
    if off is not None:
        head_part, rest = existing[:off], existing[off:]
    else:
        head_part, rest = existing, ""
    atomic_write_text(f, head_part.rstrip() + "\n\n" + "".join(entries) + rest)


_DIM_TAG = {"logic": "ANALYSIS-LOGIC", "correctness": "ANALYSIS-LOGIC",
            "optimization": "ANALYSIS-OPT"}
_SEV_RANK = {"P1": 0, "P2": 1, "P3": 2}

_FINDINGS_HEADER_PREFIX = "# Findings — "


@_under_findings_lock
def append_analysis_findings_md(project_dir: Path, project_name: str,
                                findings: list[dict], date: str,
                                output: str = "findings") -> list[dict]:
    """In artifact mode return new rows without writing the findings log."""
    rows = [f for f in findings if f.get("dimension") in _DIM_TAG]
    if not rows:
        return []
    f = project_dir / "FINDINGS.md"
    if f.is_symlink():
        raise ValueError("refusing to update linked FINDINGS.md")
    existing_hashes = existing_finding_hashes(f)
    rows = [x for x in rows if finding_hash(x) not in existing_hashes]
    if not rows or output == "artifact":
        return rows
    header = findings_header(project_name)
    rows.sort(key=lambda x: _SEV_RANK.get(x.get("severity", "P3"), 3))
    entries = []
    for x in rows:
        tag = _DIM_TAG[x["dimension"]]
        sev = x.get("severity", "P3")
        desc = _mask(x.get("description", "").strip())
        sug = _mask(x.get("suggestion", "").strip())
        file_ref = _mask(f"{x.get('file','')}:{x.get('lines','')}")
        head = desc[:60] + ("..." if len(desc) > 60 else "")
        unv = " [unverified]" if x.get("verification") == "unverified" else ""
        entries.append(
            f"## {date} · project-analysis [{tag}]: {head} [{sev}]{unv}\n"
            f"**Context:** project-analysis, file {file_ref}, dimension={x['dimension']}\n"
            f"**What:** {desc}\n"
            f"**Proposal:** {sug}\n"
            f"**Status:** open\n\n"
        )
    existing = f.read_text(encoding="utf-8") if f.exists() else header
    if not existing.startswith(_FINDINGS_HEADER_PREFIX):
        existing = header + existing
    off = _first_section_offset(existing)
    if off is not None:
        head_part, rest = existing[:off], existing[off:]
    else:
        head_part, rest = existing, ""
    atomic_write_text(f, head_part.rstrip() + "\n\n" + "".join(entries) + rest)
    return rows


def write_architecture_audit(wiki_projects_root: Path, project_name: str,
                             arch_findings: list[dict], summary: str, date: str) -> Path | None:
    """Append a section when analysis is repeated on the same day."""
    rows = [f for f in arch_findings if f.get("dimension") == "architecture"]
    if not rows:
        return None
    wiki_name = project_name.lstrip("_")
    page_dir = wiki_projects_root / wiki_name
    if page_dir.resolve().parent != wiki_projects_root.resolve() or page_dir.is_symlink():
        raise ValueError("invalid architecture report directory")
    page_dir.mkdir(parents=True, exist_ok=True)
    page = page_dir / f"architecture-audit-{date}.md"

    body = []
    if summary:
        body.append(f"{_mask(summary)}\n\n")
    for x in rows:
        body.append(f"### {_mask(x.get('description','').strip())}\n")
        body.append(f"{_mask(x.get('suggestion','').strip())}\n\n")

    if page.is_symlink():
        raise ValueError("refusing to update linked report")
    if page.exists():
        old = page.read_text(encoding="utf-8")
        atomic_write_text(page, old.rstrip() + f"\n\n## Findings (run {datetime.now():%Y-%m-%d %H:%M})\n\n"
                          + "".join(body))
        return page

    fm = (
        f"---\n"
        f"title: {json.dumps(f'Architecture audit ({project_name}, {date})', ensure_ascii=False)}\n"
        f"sources: [project-analysis]\n"
        f"updated: {date}\n"
        f"---\n\n"
    )
    head = f"# Architecture audit — {project_name} ({date})\n\n"
    if summary:
        head += body.pop(0)
    atomic_write_text(page, fm + head + "## Findings\n\n" + "".join(body)
                      + "\n[[projects/" + wiki_name + "/index]] · [[project-analysis]]\n")
    return page
