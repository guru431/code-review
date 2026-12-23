"""Serialize local catalog updates and roll back interrupted groups of files."""
import json
from contextlib import contextmanager
from pathlib import Path

from crutils import atomic_write_text
from review_config import _state_rmw_lock
from review_inputs import strict_json


@contextmanager
def transaction(root, paths):
    root = Path(root)
    journal = root / ".pending.json"

    def restore():
        for name, old in strict_json(journal.read_text(encoding="utf-8")).items():
            path = root / name
            if not path.resolve().is_relative_to(root.resolve()) or path.is_symlink():
                raise ValueError("Invalid catalog transaction")
            if old is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write_text(path, old)
        journal.unlink()

    with _state_rmw_lock(root / ".catalog", required=True):
        if journal.exists():
            restore()
        originals = {str(p.relative_to(root)): p.read_text(encoding="utf-8") if p.exists() else None
                     for p in paths if p.is_relative_to(root)}
        atomic_write_text(journal, json.dumps(originals, ensure_ascii=False))
        try:
            yield
        except BaseException:
            restore()
            raise
        journal.unlink()


def load(path, default):
    try:
        return strict_json(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))


def response(text):
    if not isinstance(text, str):
        return None
    import re
    fence = re.fullmatch(r"\s*```(?:json)?\s*\n(.*?)\n```\s*", text, re.S)
    try:
        return strict_json(fence[1] if fence else text)
    except ValueError:
        return None
