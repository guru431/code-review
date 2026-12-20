"""Deduplicate exact matches independently from semantic verification."""
import json
from pathlib import Path

from crutils import finding_hash, atomic_write_text
from review_config import PATTERNS_DIR

DATA_DIR = PATTERNS_DIR / "data"
CATALOG_SIG = DATA_DIR / "catalog_signatures.json"
CANDIDATE_SIG = DATA_DIR / "candidate_signatures.json"


def member_hashes(member_ids, findings) -> list[str]:
    out = set()
    for i in member_ids:
        if type(i) is int and 0 <= i < len(findings):
            out.add(finding_hash(findings[i]))
    return sorted(out)


def load_signatures(path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or not all(
        isinstance(items, list) and all(isinstance(item, str) for item in items)
        for items in data.values()
    ):
        raise ValueError(f"Invalid signature table {path}")
    return data


def save_signatures(path, sigs: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(Path(path), json.dumps(sigs, ensure_ascii=False, indent=2))


def all_hashes(*sig_dicts) -> set:
    s = set()
    for d in sig_dicts:
        for hashes in (d or {}).values():
            s.update(hashes)
    return s
