"""Store findings after delivery, merging concurrent updates per project."""

from pathlib import Path

from crutils import _state_rmw_lock, filter_seen, finding_hash, load_seen, save_seen


def register_seen(findings: list[dict], seen: dict, project: str, now: float, *, sig=None, rejected=False) -> None:
    """Use the same category or dimension as the shared finding hash."""
    for f in findings:
        seen[f"{project}:{finding_hash(f)}"] = {
            "ts": now, "project": project, "file": f.get("file"),
            "kind": f.get("category") or f.get("dimension"),
            "sev": f.get("severity"), "sig": sig,
            "verdict": "rejected" if rejected else f.get("verification", "accepted"),
        }


def save_project_seen(path: Path, seen: dict, project: str, now: float, ttl_days: int) -> None:
    """Merge only entries observed by this process, retaining newer timestamps."""
    with _state_rmw_lock(path, required=True):
        current = load_seen(path, strict=True)
        prefix = f"{project}:"
        for key, entry in seen.items():
            if (not key.startswith(prefix) or not isinstance(entry, dict)
                    or entry.get("ts") != now):
                continue
            newer = current.get(key)
            if isinstance(newer, dict):
                ts = newer.get("ts")
                if type(ts) in (int, float) and now <= ts < float("inf"):
                    continue
            current[key] = entry
        save_seen(path, current, ttl_days, now=now)
