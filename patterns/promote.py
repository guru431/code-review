"""Apply approved changes to a local candidate queue and catalog."""
import re
from pathlib import Path

from crutils import atomic_write_text
from patterns import signatures as sig
from patterns.catalog_build import headings
from crutils import _markdown_lines


def next_ap_id(catalog_md: str, reserved=()) -> str:
    nums = [int(m[1]) for _, title in headings(catalog_md) if (m := re.match(r"^###\s+AP-(\d+)\b", title))]
    nums.extend(int(m[1]) for key in reserved if (m := re.fullmatch(r"AP-(\d+)", key)))
    return f"AP-{(max(nums) + 1) if nums else 1:03d}"


def append_pattern(catalog_md_path, block: str, section: str | None = None) -> None:
    """Append a block under a section, creating that section as needed."""
    p = Path(catalog_md_path)
    txt = p.read_text(encoding="utf-8").rstrip()
    if section:
        sections = [(pos, title) for pos, title in headings(txt) if title.startswith(("## ", "# "))]
        for i, (_, title) in enumerate(sections):
            if title.rstrip() == f"## {section}":
                if i + 1 < len(sections):
                    cut = sections[i + 1][0]
                    atomic_write_text(p, txt[:cut].rstrip() + "\n\n" + block.strip() + "\n\n" + txt[cut:] + "\n")
                    return
                break
        else:
            txt += f"\n\n## {section}"
    atomic_write_text(p, txt + "\n\n" + block.strip() + "\n")


def remove_candidate(candidates_md_path, title: str) -> bool:
    p = Path(candidates_md_path)
    text = p.read_text(encoding="utf-8")
    lines = text.splitlines()
    # Anchor at the list marker, preserving references in other candidates.
    marker = f"- **{title}**"
    def selected(line):
        if title.startswith("candidate-"):
            return f" — id={title} " in line
        return line.lstrip().startswith(marker) and " — id=candidate-" not in line
    visible = {pos for pos, line in _markdown_lines(text) if selected(line)}
    kept = []
    pos = 0
    for line in text.splitlines(keepends=True):
        if pos not in visible:
            kept.append(line.rstrip("\r\n"))
        pos += len(line)
    removed = len(kept) != len(lines)
    if not any(ln.lstrip().startswith("- **") for ln in kept):
        body = [ln for ln in kept if ln.strip() not in ("_Пусто._", "_Empty._")]
        kept = body + ["", "_Empty._"]
    atomic_write_text(p, "\n".join(kept).rstrip() + "\n")
    return removed


def record_signature(ap_id, title, catalog_sig_path=None, candidate_sig_path=None) -> None:
    catalog_sig_path = catalog_sig_path or sig.state_paths.CATALOG_SIG
    candidate_sig_path = candidate_sig_path or sig.state_paths.CANDIDATE_SIG
    cat = sig.load_signatures(catalog_sig_path)
    cand = sig.load_signatures(candidate_sig_path)
    if not cand.get(title):
        raise ValueError(f"Candidate signature missing or empty: {title}")
    cat[ap_id] = cand.pop(title)
    sig.save_signatures(catalog_sig_path, cat)
    sig.save_signatures(candidate_sig_path, cand)
