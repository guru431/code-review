from datetime import datetime

import pytest

from conftest import _load

rs = _load("runstate", "runstate.py")


def _files(sizes):
    return [(f"f{i}.py", "x" * n) for i, n in enumerate(sizes)]


def test_sig_stable_for_same_files():
    a = rs.partition_sig(_files([100, 200]), 250_000)
    b = rs.partition_sig(list(reversed(_files([100, 200]))), 250_000)
    assert a == b


def test_sig_changes_when_file_edited():
    a = rs.partition_sig(_files([100, 200]), 250_000)
    b = rs.partition_sig(_files([100, 201]), 250_000)
    assert a != b


def test_same_length_edit_resets_completed_part_but_unchanged_input_resumes():
    before = [("app.py", "allowed = False")]
    after = [("app.py", "allowed = True ")]
    assert len(before[0][1]) == len(after[0][1])
    st = rs.new_run("default", "2026-08-08", ["demo"], now=1000.0)
    sig = rs.partition_sig(before, 1000)
    entry = rs.project_entry(st, "demo", sig, 1)
    rs.mark_part_done(st, "demo", 1, {"new": 1}, now=1001.0)
    assert rs.project_entry(st, "demo", rs.partition_sig(before, 1000), 1) is entry
    assert entry["done_parts"] == [1]
    changed = rs.project_entry(st, "demo", rs.partition_sig(after, 1000), 1)
    assert changed["done_parts"] == []
    assert changed["stats"]["new"] == 0


def test_sig_changes_with_max_chars():
    a = rs.partition_sig(_files([100]), 250_000)
    b = rs.partition_sig(_files([100]), 100_000)
    assert a != b


def test_weekend_deadline_from_saturday_is_sunday_2359():
    sat = datetime(2026, 8, 8, 10, 0, 0).timestamp()
    d = datetime.fromtimestamp(rs.weekend_deadline(sat))
    assert (d.year, d.month, d.day) == (2026, 8, 9)
    assert (d.hour, d.minute, d.second) == (23, 59, 59)


def test_weekend_deadline_from_sunday_is_same_day():
    sun = datetime(2026, 8, 9, 3, 0, 0).timestamp()
    d = datetime.fromtimestamp(rs.weekend_deadline(sun))
    assert (d.year, d.month, d.day) == (2026, 8, 9)


def test_paused_is_resumable():
    st = rs.new_run("default", "2026-08-08", ["a"], now=1000.0)
    st["status"] = "paused"
    assert rs.is_resumable(st, now=1000.0) is True


def test_fresh_running_is_not_resumable():
    st = rs.new_run("default", "2026-08-08", ["a"], now=1000.0)
    st["status"] = "running"
    st["heartbeat_ts"] = 1000.0
    assert rs.is_resumable(st, now=1600.0) is False


def test_stale_running_is_resumable():
    st = rs.new_run("default", "2026-08-08", ["a"], now=1000.0)
    st["status"] = "running"
    st["heartbeat_ts"] = 1000.0
    assert rs.is_resumable(st, now=1000.0 + rs.STALE_RUNNING_SEC + 1) is True


def test_running_with_heartbeat_before_boot_is_resumable_at_once():
    st = rs.new_run("default", "2026-08-08", ["a"], now=1000.0)
    st["heartbeat_ts"] = 1000.0
    assert rs.is_resumable(st, now=1600.0, boot_ts=1300.0) is True


def test_running_with_heartbeat_after_boot_waits_for_threshold():
    st = rs.new_run("default", "2026-08-08", ["a"], now=1000.0)
    st["heartbeat_ts"] = 1000.0
    assert rs.is_resumable(st, now=1600.0, boot_ts=500.0) is False
    assert rs.is_resumable(st, now=1000.0 + rs.STALE_RUNNING_SEC + 1, boot_ts=500.0) is True


def test_project_entry_created_then_reused():
    st = rs.new_run("default", "2026-08-08", ["net"], now=1000.0)
    e1 = rs.project_entry(st, "net", "sig1", 17)
    rs.mark_part_done(st, "net", 1, {"new": 2, "P1": 1}, now=1001.0)
    e2 = rs.project_entry(st, "net", "sig1", 17)
    assert e2 is e1
    assert e2["done_parts"] == [1]
    assert e2["stats"]["new"] == 2
    assert e2["stats"]["P1"] == 1


def test_project_entry_resets_on_sig_mismatch():
    st = rs.new_run("default", "2026-08-08", ["net"], now=1000.0)
    rs.project_entry(st, "net", "sig1", 17)
    rs.mark_part_done(st, "net", 1, {"new": 2}, now=1001.0)
    e = rs.project_entry(st, "net", "sig2", 12)
    assert e["done_parts"] == []
    assert e["n_parts"] == 12
    assert e["stats"]["new"] == 0


def test_mark_part_done_is_idempotent():
    st = rs.new_run("default", "2026-08-08", ["net"], now=1000.0)
    rs.project_entry(st, "net", "sig1", 3)
    rs.mark_part_done(st, "net", 1, {"new": 1}, now=1001.0)
    rs.mark_part_done(st, "net", 1, {"new": 1}, now=1002.0)
    assert st["projects"]["net"]["done_parts"] == [1]
    assert st["projects"]["net"]["stats"]["new"] == 1


def test_mark_part_done_updates_heartbeat():
    st = rs.new_run("default", "2026-08-08", ["net"], now=1000.0)
    rs.project_entry(st, "net", "sig1", 3)
    rs.mark_part_done(st, "net", 2, {}, now=5555.0)
    assert st["heartbeat_ts"] == 5555.0


def test_remaining_projects_respects_queue_order():
    st = rs.new_run("default", "2026-08-08", ["a", "b", "c"], now=1000.0)
    st["completed"] = ["b"]
    assert rs.remaining_projects(st) == ["a", "c"]


def test_save_then_load_roundtrip(tmp_path):
    st = rs.new_run("default", "2026-08-08", ["a"], now=1000.0)
    rs.project_entry(st, "a", "sig", 2)
    rs.mark_part_done(st, "a", 1, {"new": 3}, now=1001.0)
    p = tmp_path / "run.json"
    rs.save_run(p, st)
    back = rs.load_run(p)
    assert back["projects"]["a"]["done_parts"] == [1]
    assert back["projects"]["a"]["stats"]["new"] == 3


def test_load_missing_returns_none(tmp_path):
    assert rs.load_run(tmp_path / "nope.json") is None


def test_load_corrupt_reports_error(tmp_path):
    p = tmp_path / "run.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid checkpoint"):
        rs.load_run(p)


@pytest.mark.parametrize("day,hour,minute,due", [
    (13, 12, 0, False), (14, 10, 0, False), (14, 10, 59, False),
    (14, 11, 0, True), (15, 23, 59, True), (16, 0, 0, False),
])
def test_missed_start_is_limited_to_current_weekend_after_grace(day, hour, minute, due):
    now = datetime(2026, 11, day, hour, minute).timestamp()
    assert rs.missed_weekend_start(None, "default", now) is due


def test_missed_start_never_restarts_current_or_live_or_foreign_run():
    now = datetime(2026, 11, 14, 12).timestamp()
    for status in ("done", "capped", "abandoned"):
        current = rs.new_run("default", "2026-11-14", [], now - 3600)
        current["status"] = status
        assert not rs.missed_weekend_start(current, "default", now)
        current["started_ts"] = now - 7 * 86400
        assert rs.missed_weekend_start(current, "default", now)
    for status, provider in (("running", "default"), ("paused", "default"), ("done", "other")):
        state = {"status": status, "provider": provider, "started_ts": now - 7 * 86400}
        assert not rs.missed_weekend_start(state, "default", now)
