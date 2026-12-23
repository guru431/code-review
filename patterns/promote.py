"""Apply approved changes to a local candidate queue and catalog."""
import re
from pathlib import Path

from crutils import atomic_write_text
from patterns import signatures as sig


def next_ap_id(catalog_md: str) -> str:
    nums = [int(m) for m in re.findall(r"AP-(\d+)", catalog_md)]
    return f"AP-{(max(nums) + 1) if nums else 1:03d}"


def append_pattern(catalog_md_path, block: str, section: str | None = None) -> None:
    """Append a block under a section, creating that section as needed."""
    p = Path(catalog_md_path)
    txt = p.read_text(encoding="utf-8").rstrip()
    if section:
        m = re.search(rf"^## {re.escape(section)}[ \t]*$", txt, re.M)
        if not m:
            txt += f"\n\n## {section}"
        else:
            nxt = re.search(r"^## ", txt[m.end():], re.M)
            if nxt:
                cut = m.end() + nxt.start()
                atomic_write_text(p, txt[:cut].rstrip() + "\n\n" + block.strip() + "\n\n" + txt[cut:] + "\n")
                return
    atomic_write_text(p, txt + "\n\n" + block.strip() + "\n")


def remove_candidate(candidates_md_path, title: str) -> bool:
    p = Path(candidates_md_path)
    lines = p.read_text(encoding="utf-8").splitlines()
    # Anchor at the list marker, preserving references in other candidates.
    marker = f"- **{title}**"
    def selected(line):
        if title.startswith("candidate-"):
            return f" — id={title} " in line
        return line.lstrip().startswith(marker) and " — id=candidate-" not in line
    kept = [ln for ln in lines if not selected(ln)]
    removed = len(kept) != len(lines)
    if not any(ln.lstrip().startswith("- **") for ln in kept):
        body = [ln for ln in kept if ln.strip() not in ("_Пусто._", "_Empty._")]
        kept = body + ["", "_Empty._"]
    atomic_write_text(p, "\n".join(kept).rstrip() + "\n")
    return removed


def record_signature(ap_id, title, catalog_sig_path=None, candidate_sig_path=None) -> None:
    catalog_sig_path = catalog_sig_path or sig.CATALOG_SIG
    candidate_sig_path = candidate_sig_path or sig.CANDIDATE_SIG
    cat = sig.load_signatures(catalog_sig_path)
    cand = sig.load_signatures(candidate_sig_path)
    if not cand.get(title):
        raise ValueError(f"Candidate signature missing or empty: {title}")
    cat[ap_id] = cand.pop(title)
    sig.save_signatures(catalog_sig_path, cat)
    sig.save_signatures(candidate_sig_path, cand)
