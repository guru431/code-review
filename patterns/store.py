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

    def checked(p):
        p = Path(p)
        if (root.is_symlink() or getattr(root, "is_junction", lambda: False)()
                or p.is_symlink() or not p.is_relative_to(root)
                or p == root or ".." in p.parts or p.resolve() != root.resolve() / p.relative_to(root)
                or p.name in {".pending.json", ".catalog.lock"}):
            raise ValueError("Invalid catalog transaction path")
        return p

    paths = [checked(path) for path in paths]

    def restore():
        if journal.is_symlink():
            raise ValueError("Invalid catalog transaction")
        saved = strict_json(journal.read_text(encoding="utf-8"))
        items = [(checked(root / name), old) for name, old in saved.items()]
        for path, old in items:
            if old is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write_text(path, old)
        journal.unlink()

    with _state_rmw_lock(root / ".catalog"):
        if journal.exists() or journal.is_symlink():
            restore()
        originals = {str(p.relative_to(root)): p.read_bytes().decode("utf-8") if p.exists() else None
                     for p in paths}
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
