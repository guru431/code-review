"""Resumable batch state. Callers supply timestamps for deterministic scheduling."""
import hashlib
import uuid
from review_inputs import strict_json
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
        "schema": 1,
        "run_id": f"{provider}_{run_date}_{uuid.uuid4().hex}",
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
    def count(value):
        return type(value) is int and value >= 0

    def labels(value):
        return isinstance(value, list) and all(isinstance(v, str) for v in value)

    def valid_files(records):
        if not isinstance(records, dict):
            return False
        for item in records.values():
            if not isinstance(item, dict):
                return False
            parts = item.get("fragments", [])
            if not isinstance(parts, list) or not all(isinstance(p, dict) for p in parts):
                return False
        return True

    if path.is_symlink():
        raise ValueError("Invalid checkpoint link")
    incompatible = False
    try:
        state = strict_json(path.read_text(encoding="utf-8"))
        if type(state.get("schema", 1)) is not int or state.get("schema", 1) != 1:
            incompatible = True
            raise ValueError()
        queue = state["queue"]
        if (any(not count(state.get(k, 0)) for k in ("windows", "infra_pauses", "parts_started", "parts_done"))
                or any(not isinstance(v, str) for k in ("errors", "skipped") for v in state[k].values())):
            raise ValueError()
        if (not isinstance(queue, list) or not all(isinstance(n, str) for n in queue)
                or len(queue) != len(set(queue)) or not isinstance(state["completed"], list)
                or state["status"] not in {"paused", "running", "capped", "done", "abandoned"}
                or not all(isinstance(state[k], str) for k in ("run_id", "provider"))
                or any(type(state[k]) not in (int, float)
                       for k in ("started_ts", "heartbeat_ts", "deadline_ts", "paused_until_ts"))
                or not set(state["completed"]).issubset(queue)
                or len(state["completed"]) != len(set(state["completed"]))
                or ("active_project" in state and state["active_project"] not in queue)
                or not isinstance(state.get("repair_baseline", {}), dict)
                or not labels(state.get("limit_alerts", []))
                or any(not isinstance(state[k], dict) or set(state[k]).difference(queue)
                       for k in ("errors", "projects", "skipped"))):
            raise ValueError()
        for p in state["projects"].values():
            done = p["done_parts"]
            if (not isinstance(p["stats"], dict) or not isinstance(done, list)
                    or not isinstance(p.get("sig"), str)
                    or any(type(n) not in (int, float) or n < 0 for n in p["stats"].values())
                    or not valid_files(p.get("carried_files", {}))
                    or not isinstance(p.get("planned", {}), dict)
                    or any(not k.isascii() or not k.isdecimal() or not labels(v)
                           for k, v in p.get("planned", {}).items())
                    or not labels(p.get("pending_files", []))
                    or any(not count(p.get(k, 0)) for k in
                           ("parts_started", "max_chars", "retry_max_chars", "resume_from_part"))
                    or not isinstance(p.get("unanswered", {}), dict)
                    or type(p["n_parts"]) is not int or p["n_parts"] < 0
                    or len(done) != len(set(done))
                    or any(type(i) is not int or not 1 <= i <= p["n_parts"] for i in done)):
                raise ValueError()
            if "coverage" in p:
                cov = p["coverage"]
                if (type(cov["files_total"]) is not int or cov["files_total"] < 0
                        or not isinstance(cov["parts"], dict)):
                    raise ValueError()
                for number, item in cov["parts"].items():
                    if (not number.isascii() or not number.isdecimal() or int(number) not in done
                            or not isinstance(item["files"], dict) or not isinstance(item["date"], str)):
                        raise ValueError()
        for records in state.get("repair_baseline", {}).values():
            if not valid_files(records):
                raise ValueError()
        return state
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        reason = " (incompatible schema)" if incompatible else ""
        raise ValueError(f"Invalid checkpoint {path}{reason}. Restore it or select a fresh --home.") from exc


def save_run(path: Path, state: dict) -> None:
    atomic_write_text(path, json.dumps({"schema": 1, **state}, ensure_ascii=False, indent=2))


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
    state["heartbeat_ts"] = now
    if part_n in p["done_parts"]:
        return
    p["done_parts"].append(part_n)
    p["done_parts"].sort()
    for k, v in delta.items():
        if k == "elapsed_s":
            v = max(0, v)
        p["stats"][k] = p["stats"].get(k, 0) + v
    p["stats"]["elapsed_s"] = round(p["stats"]["elapsed_s"], 2)
    state["heartbeat_ts"] = now


def remaining_projects(state: dict) -> list[str]:
    queue = state["queue"]
    active = state.get("active_project")
    if active in queue:
        start = queue.index(active)
        queue = queue[start:] + queue[:start]
    done = set(state.get("completed", []))
    return [n for n in queue if n not in done]
