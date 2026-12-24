"""Route verified logic, optimizations, ideas and architecture notes."""

import json
import re
from datetime import datetime
from pathlib import Path

from crutils import (_under_findings_lock, atomic_write_text, existing_finding_hashes,
                     finding_hash, findings_header, first_section_offset,
                     ideas_header, mask_secrets, split_findings_blocks, read_for_rewrite)

_first_section_offset = first_section_offset


def _mask(text: str) -> str:
    return " ".join(mask_secrets(text or "").splitlines())


def _idea_key(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


_IDEA_WHAT_RE = re.compile(r"(?m)^\*\*(?:Что|What):\*\*\s*(.+)$")


def idea_keys(text: str) -> set[str]:
    """Match both headings and the original idea text, including legacy labels."""
    keys: set[str] = set()
    _, blocks = split_findings_blocks(text)
    for b in blocks:
        head = b.splitlines()[0]
        m = _IDEA_WHAT_RE.search(b)
        if m:
            keys.add(_idea_key(m.group(1)))
        if "·" in head:
            keys.add(_idea_key(re.sub(r"\s+\[P\d\]$", "", head.split("·", 1)[1])))
    return keys


def known_ideas(project_dir):
    keys = set()
    for name in ("IDEAS.md", "IDEAS-archive.md"):
        path = project_dir / name
        if path.is_symlink():
            raise ValueError(f"refusing to read linked {name}")
        if path.is_file():
            keys.update(idea_keys(read_for_rewrite(path) or ""))
    return keys


def duplicate_idea(desc, known):
    desc = _mask(desc.strip())
    head = desc[:60] + ("..." if len(desc) > 60 else "")
    return _idea_key(desc) in known or _idea_key(head) in known


@_under_findings_lock
def append_ideas_md(project_dir: Path, project_name: str, features: list[dict], date: str) -> None:
    if not features:
        return
    f = project_dir / "IDEAS.md"
    if f.is_symlink():
        raise ValueError("refusing to update linked IDEAS.md")
    header = ideas_header(project_name)
    existing_text = read_for_rewrite(f) if f.exists() else ""
    if existing_text is None:
        return
    known = known_ideas(project_dir)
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
            f"## {date} · {head} [{x.get('severity', 'P3')}]\n"
            f"**Context:** {_mask(x.get('file'))}:{_mask(str(x.get('lines', '')))}\n"
            f"**Pain:** {pain}\n"
            f"**Proposal:** {sug}\n"
            f"**What:** {desc}\n"
            f"**Status:** proposed\n\n"
        )
    if not entries:
        return
    existing = existing_text or header
    if not existing.lstrip("\ufeff").startswith("# Ideas — "):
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
    existing_hashes.update(existing_finding_hashes(project_dir / "FINDINGS-archive.md", include_closed=True))
    if output != "artifact" and f.exists():
        original = read_for_rewrite(f)
        if original is None:
            return []
        text = original.replace("\r\n", "\n")
        original = text
        for row in rows:
            key = finding_hash(row)
            if key not in existing_hashes:
                continue
            def update(m):
                line = m[1]
                sev = row.get("severity", "P3")
                line = re.sub(r"\[P[123]\]", lambda old: min(old[0], f"[{sev}]"), line)
                if row.get("verification") != "unverified":
                    line = line.removesuffix(" [unverified]")
                return line
            text = re.sub(r"(?m)^(## .*?)(?=\n<!-- finding:" + key + r" -->)", update, text)
        if text != original:
            atomic_write_text(f, text)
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
            f"<!-- finding:{finding_hash(x)} -->\n"
            f"**Context:** project-analysis, file {file_ref}, dimension={x['dimension']}\n"
            f"**What:** {desc}\n"
            f"**Proposal:** {sug}\n"
            f"**Status:** open\n\n"
        )
    existing = read_for_rewrite(f) if f.exists() else header
    if existing is None:
        return []
    if not existing.lstrip("\ufeff").startswith(_FINDINGS_HEADER_PREFIX):
        existing = header + existing
    off = _first_section_offset(existing)
    if off is not None:
        head_part, rest = existing[:off], existing[off:]
    else:
        head_part, rest = existing, ""
    atomic_write_text(f, head_part.rstrip() + "\n\n" + "".join(entries) + rest)
    return rows


def audit_path(wiki_projects_root, project_name, date):
    directory = wiki_projects_root / project_name.lstrip("_")
    if directory.resolve().parent != wiki_projects_root.resolve() or directory.is_symlink():
        raise ValueError("invalid architecture report directory")
    page = directory / f"architecture-audit-{date}.md"
    if page.is_symlink() or page.resolve().parent != directory.resolve():
        raise ValueError("refusing to update linked report")
    return page


def write_architecture_audit(wiki_projects_root: Path, project_name: str,
                             arch_findings: list[dict], summary: str, date: str, delivery=None) -> Path | None:
    """Append a section when analysis is repeated on the same day."""
    rows = [f for f in arch_findings if f.get("dimension") == "architecture"]
    if not rows:
        return None
    wiki_name = project_name.lstrip("_")
    page = audit_path(wiki_projects_root, project_name, date)
    page.parent.mkdir(parents=True, exist_ok=True)

    body = []
    marker = f"<!-- delivery:{delivery} -->" if delivery else ""
    if summary:
        body.append(f"{_mask(summary)}\n\n")
    for x in rows:
        body.append(f"### {_mask(x.get('description','').strip())}\n")
        body.append(f"{_mask(x.get('suggestion','').strip())}\n\n")

    from review_config import _state_rmw_lock
    with _state_rmw_lock(page):
        if marker:
            if page.is_symlink():
                raise ValueError("refusing to update linked report")
            if page.exists() and marker in page.read_text(encoding="utf-8"):
                return page
            body.append(marker + "\n")
        return _append_report(page, body, project_name, date, summary, wiki_name)


def _append_report(page, body, project_name, date, summary, wiki_name):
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
