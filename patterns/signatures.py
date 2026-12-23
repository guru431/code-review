"""Deduplicate exact matches independently from semantic verification."""
import hashlib
import json
from pathlib import Path

from crutils import finding_hash, atomic_write_text
from review_config import PATTERNS_DIR

DATA_DIR = PATTERNS_DIR / "data"
CATALOG_SIG = DATA_DIR / "catalog_signatures.json"
CANDIDATE_SIG = DATA_DIR / "candidate_signatures.json"


def candidate_id(candidate):
    return candidate.get("id") or candidate["title"]


def stable_id(candidate):
    fields = [candidate[k] for k in ("platform", "title", "detect")]
    return "candidate-" + hashlib.sha256(json.dumps(fields).encode()).hexdigest()[:20]


def observation(f):
    root = f.get("project_root_hash") or f.get("project")
    key = finding_hash(f)
    if not root:
        return key
    return hashlib.sha256(f"{root}:{key}:{f.get('line')}".encode()).hexdigest()[:24]


def member_hashes(member_ids, findings) -> list[str]:
    out = set()
    for i in member_ids:
        if type(i) is int and 0 <= i < len(findings):
            out.add(observation(findings[i]))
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
