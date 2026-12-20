import json

import coverage_manifest as cm
from conftest import _load

cr = _load("code_review_cron", "code-review-cron.py")
rs = _load("runstate", "runstate.py")


def _entry(files_total=2):
    e = {"sig": "s", "n_parts": 2, "done_parts": [], "stats": {}}
    cm.start_project(e, files_total)
    return e


def test_manifest_pins_the_version_that_was_reviewed():
    e = _entry()
    cm.record_part(e, 1, [("demo/app.py", "версия 1")], date="2026-01-15")
    rec = cm.project_manifest(e)["files"]["demo/app.py"]
    assert rec["sha256"] == cm.file_digest("версия 1")
    assert rec["part"] == 1 and rec["date"] == "2026-01-15"
    assert rec["sha256"] != cm.file_digest("версия 2")


def test_repeated_part_does_not_inflate_coverage():
    e = _entry(files_total=3)
    cm.record_part(e, 1, [("a.py", "x")], date="2026-01-15")
    cm.record_part(e, 1, [("a.py", "x")], date="2026-01-22")
    m = cm.project_manifest(e)
    assert m["parts"] == {"reviewed": 1, "total": 2}
    assert len(m["files"]) == 1
    assert m["files"]["a.py"]["date"] == "2026-01-22"


def _state_with_one_part(files_total=2, n_parts=2):
    state = rs.new_run("default", "2026-01-15", ["demo", "other"], now=1000.0)
    entry = rs.project_entry(state, "demo", "sig-demo", n_parts)
    cm.start_project(entry, files_total)
    cm.record_part(entry, 1, [("demo/app.py", "x")], date="2026-01-15")
    return state


def test_capped_run_is_not_reported_complete():
    state = _state_with_one_part()
    m = cm.run_manifest(state, date="2026-01-15", provider="default",
                        status="capped", remaining=["demo", "other"])
    assert m["complete"] is False
    assert m["parts"] == {"reviewed": 1, "total": 2}
    assert m["not_reviewed"] == ["demo", "other"]
    assert m["projects"]["demo"]["files"]["demo/app.py"]["sha256"] == cm.file_digest("x")


def test_fully_reviewed_run_is_complete():
    state = _state_with_one_part(files_total=1, n_parts=1)
    state["completed"] = ["demo", "other"]
    state["skipped"] = {"other": "not-code"}
    m = cm.run_manifest(state, date="2026-01-15", provider="default",
                        status="done", remaining=[])
    assert m["complete"] is True
    assert m["projects"]["other"]["skipped"] == "not-code"


def test_review_project_records_reviewed_files(tmp_path, monkeypatch):
    files = [("f0.py", "a" * 200_000), ("f1.py", "b" * 200_000)]
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: files)
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "review_part", lambda label, pf, s: {
        "elapsed_s": 1.0, "usage": {}, "raw_content": "[]", "findings": []})

    state = rs.new_run("default", "2026-01-15", ["proj"], now=1000.0)
    state["deadline_ts"] = float("inf")
    cr.review_project("proj", tmp_path, {}, state)

    m = cm.project_manifest(state["projects"]["proj"])
    assert m["parts"] == {"reviewed": 2, "total": 2}
    assert set(m["files"]) == {"f0.py", "f1.py"}
    assert m["files"]["f0.py"]["sha256"] == cm.file_digest("a" * 200_000)


def test_finalize_report_carries_coverage_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "send_telegram_digest", lambda s, d, r: None)
    state = _state_with_one_part()
    cr.RUN_PATH = tmp_path / "run.json"
    cr.LOG_PATH = tmp_path / "run.log"
    cr.SEEN_PATH = tmp_path / "seen.json"
    cr.CURSOR_PATH = tmp_path / "cursor.json"

    cr.finalize(state, "capped")

    report = json.loads(cr.LOG_PATH.read_text(encoding="utf-8"))
    assert report["summary"] is not None
    assert report["coverage"]["complete"] is False
    assert "demo/app.py" in report["coverage"]["projects"]["demo"]["files"]
