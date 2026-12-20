"""Resumable batch state. Callers supply timestamps for deterministic scheduling."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from crutils import atomic_write_text

STALE_RUNNING_SEC = 2 * 3600

_EMPTY_STATS = {"total": 0, "after_suppress": 0, "new": 0,
                "P1": 0, "P2": 0, "P3": 0, "elapsed_s": 0.0}


def partition_sig(files: list[tuple[str, str]], max_chars: int) -> str:
    # A new partition size or an edit of equal length invalidates progress.
    payload = str(max_chars) + "\n" + "\n".join(
        json.dumps([rel, hashlib.sha256(content.encode("utf-8")).hexdigest()],
                   ensure_ascii=False) for rel, content in sorted(files)
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def weekend_deadline(started_ts: float) -> float:
    d = datetime.fromtimestamp(started_ts)
    days_ahead = 6 - d.weekday()  # Monday=0 … Sunday=6
    sunday = (d + timedelta(days=days_ahead)).replace(
        hour=23, minute=59, second=59, microsecond=0
    )
    return sunday.timestamp()


def new_run(provider: str, run_date: str, queue: list[str], now: float) -> dict:
    return {
        "run_id": f"{provider}_{run_date}",
        "provider": provider,
        "status": "running",
        "started_ts": now,
        "deadline_ts": weekend_deadline(now),
        "heartbeat_ts": now,
        "paused_until_ts": 0.0,
        "windows": 1,
        "queue": list(queue),
        "completed": [],
        "errors": {},
        "skipped": {},
        "projects": {},
    }


def load_run(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def save_run(path: Path, state: dict) -> None:
    atomic_write_text(path, json.dumps(state, ensure_ascii=False, indent=2))


def is_resumable(state: dict, now: float, boot_ts: float | None = None) -> bool:
    if state.get("status") == "paused":
        return True
    if state.get("status") == "running":
        # A heartbeat preceding the last reboot is stale regardless of its age.
        heartbeat = state.get("heartbeat_ts", 0.0)
        if boot_ts is not None and heartbeat < boot_ts:
            return True
        return now - heartbeat > STALE_RUNNING_SEC
    return False


def missed_weekend_start(state: dict | None, provider: str, now: float,
                         schedule_timezone: str | None = None) -> bool:
    """Allow a scheduler retry one hour after a missed Saturday 10:00 start."""
    zone = timezone.utc if schedule_timezone == "UTC" else (
        ZoneInfo(schedule_timezone) if schedule_timezone else None)
    local = datetime.fromtimestamp(now, zone)
    if local.weekday() not in (5, 6):
        return False
    scheduled = (local - timedelta(days=local.weekday() - 5)).replace(
        hour=10, minute=0, second=0, microsecond=0)
    if local < scheduled + timedelta(hours=1):
        return False
    if state is None:
        return True
    return (state.get("provider") == provider
            and state.get("status") in ("done", "abandoned", "capped")
            and state.get("started_ts", now) < scheduled.timestamp())


def project_entry(state: dict, name: str, sig: str, n_parts: int) -> dict:
    p = state["projects"].get(name)
    if p is None or p.get("sig") != sig:
        p = {"sig": sig, "n_parts": n_parts, "done_parts": [],
             "stats": dict(_EMPTY_STATS)}
        state["projects"][name] = p
    else:
        p["n_parts"] = n_parts
    return p


def mark_part_done(state: dict, name: str, part_n: int, delta: dict, now: float) -> None:
    p = state["projects"][name]
    if part_n not in p["done_parts"]:
        p["done_parts"].append(part_n)
        p["done_parts"].sort()
    for k, v in delta.items():
        p["stats"][k] = p["stats"].get(k, 0) + v
    p["stats"]["elapsed_s"] = round(p["stats"]["elapsed_s"], 2)
    state["heartbeat_ts"] = now


def remaining_projects(state: dict) -> list[str]:
    done = set(state.get("completed", []))
    return [n for n in state["queue"] if n not in done]
