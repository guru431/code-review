import pytest

from crutils import load_seen
from panalysis.dedup import finding_hash, filter_seen, register_seen, save_project_seen
from panalysis.routing import append_ideas_md


DAY = 24 * 60 * 60


def test_hash_ignores_line_numbers():
    a = {"file": "x.py", "dimension": "logic", "description": "ошибка в строке 10"}
    b = {"file": "x.py", "dimension": "logic", "description": "ошибка в строке 9999"}
    assert finding_hash(a) == finding_hash(b)


def test_filter_seen_does_not_register_until_register_seen():
    seen = {}
    findings = [{"file": "a.py", "dimension": "feature", "description": "новая фича", "severity": "P3"}]
    new1 = filter_seen(findings, seen, now=1000.0, project="demo")
    assert len(new1) == 1 and seen == {}
    register_seen(new1, seen, "demo", now=1000.0)
    assert len(seen) == 1
    new2 = filter_seen(findings, seen, now=1001.0, project="demo")
    assert new2 == []


def test_filter_seen_refreshes_ttl_on_rehit():
    seen = {}
    findings = [{"file": "a.py", "dimension": "logic", "description": "стабильная находка"}]
    register_seen(findings, seen, "demo", now=1000.0)
    filter_seen(findings, seen, now=2000.0, project="demo")
    h = finding_hash(findings[0])
    assert seen[f"demo:{h}"]["ts"] == 2000.0


def test_old_seen_entry_expires_before_it_can_be_refreshed():
    finding = {"file": "-", "dimension": "feature", "description": "новая фича"}
    fresh = {finding_hash(finding): {"project": "demo", "ts": DAY}}
    stale = {finding_hash(finding): {"project": "demo", "ts": DAY}}

    assert filter_seen([finding], fresh, now=30 * DAY) == []
    assert fresh[finding_hash(finding)]["ts"] == 30 * DAY
    assert filter_seen([finding], stale, now=32 * DAY) == [finding]
    assert stale[finding_hash(finding)]["ts"] == DAY


def test_legacy_seen_entry_matches_only_its_project(tmp_path):
    finding = {"file": "-", "dimension": "feature", "description": "новая фича"}
    now = 30 * DAY
    seen = {finding_hash(finding): {"project": "alpha", "ts": DAY}}
    assert filter_seen([finding], seen, now=now, project="alpha") == []
    assert filter_seen([finding], seen, now=now, project="beta") == [finding]
    register_seen([finding], seen, "beta", now=now)
    assert filter_seen([finding], seen, now=now, project="alpha") == []
    assert filter_seen([finding], seen, now=now, project="beta") == []

    append_ideas_md(tmp_path, "alpha", [finding], date="2026-01-01")
    expired = filter_seen([finding], seen, now=now + 31 * DAY, project="alpha")
    assert expired == [finding]
    append_ideas_md(tmp_path, "alpha", expired, date="2026-02-01")
    assert (tmp_path / "IDEAS.md").read_text(encoding="utf-8").count("## ") == 1


def test_stale_store_snapshot_cannot_replace_another_projects_entries(tmp_path):
    path = tmp_path / "seen.json"
    finding = {"file": "-", "dimension": "feature", "description": "новая фича"}
    alpha, beta = load_seen(path), load_seen(path)
    register_seen([finding], alpha, "alpha", now=1000.0)
    register_seen([finding], beta, "beta", now=1001.0)

    save_project_seen(path, beta, "beta", now=1001.0, ttl_days=30)
    save_project_seen(path, alpha, "alpha", now=1000.0, ttl_days=30)
    assert {entry["project"] for entry in load_seen(path).values()} == {"alpha", "beta"}


def test_state_merge_preserves_unreadable_store(tmp_path):
    path = tmp_path / "seen.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        save_project_seen(path, {}, "demo", now=1000.0, ttl_days=30)
    assert path.read_text(encoding="utf-8") == "{"
