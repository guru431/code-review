"""Check quota limits before startup and part limits during a run."""
import pytest
from conftest import _load

cr = _load("code_review_cron", "code-review-cron.py")


def test_monthly_limit_uses_config_and_environment(monkeypatch):
    monkeypatch.delenv("CODE_REVIEW_MAX_MONTHLY_PCT", raising=False)
    monkeypatch.setattr(cr.config, "MAX_MONTHLY_PCT", 77.0)
    assert cr.monthly_budget_limit() == 77
    monkeypatch.setenv("CODE_REVIEW_MAX_MONTHLY_PCT", "55")
    assert cr.monthly_budget_limit() == 55


@pytest.mark.parametrize("limit", ["nan", "inf", "-1", "101"])
def test_invalid_threshold_cannot_disable_quota_limit(monkeypatch, limit):
    monkeypatch.setenv("CODE_REVIEW_MAX_MONTHLY_PCT", limit)
    with pytest.raises(ValueError):
        cr.monthly_budget_limit()


def _gate(monkeypatch, monthly, threshold=60.0, weekly=None, weekly_threshold=90.0):
    monkeypatch.setattr(cr, "MAX_MONTHLY_PCT", threshold)
    monkeypatch.setattr(cr, "MAX_WEEKLY_PCT", weekly_threshold)
    usage = {}
    if monthly is not None:
        usage["monthly"] = monthly
    if weekly is not None:
        usage["weekly"] = weekly
    monkeypatch.setattr(cr.config, "usage_percent", lambda provider: usage)
    return cr.budget_gate()


def test_gate_blocks_above_threshold(monkeypatch):
    reason = _gate(monkeypatch, 81.0)
    assert reason and "81%" in reason


def test_gate_blocks_exactly_at_threshold(monkeypatch):
    assert _gate(monkeypatch, 60.0) is not None


def test_gate_allows_below_threshold(monkeypatch):
    assert _gate(monkeypatch, 59.9) is None


def test_gate_ignores_unknown_usage_windows(monkeypatch):
    monkeypatch.setattr(cr, "MAX_MONTHLY_PCT", 60.0)
    monkeypatch.setattr(cr.config, "usage_percent", lambda provider: {"five_hour": 100.0, "monthly": 20.0})
    assert cr.budget_gate() is None


def test_gate_blocks_on_exhausted_weekly_window(monkeypatch):
    reason = _gate(monkeypatch, 20.0, weekly=95.0)
    assert reason and "недельная квота" in reason and "95%" in reason


def test_gate_allows_when_weekly_below_its_threshold(monkeypatch):
    assert _gate(monkeypatch, 20.0, weekly=70.0) is None


def test_gate_fails_open_when_usage_unknown(monkeypatch):
    assert _gate(monkeypatch, None) is None


def test_standalone_budget_reads_only_requested_periods(monkeypatch):
    monkeypatch.setenv("CODE_REVIEW_USED_WEEKLY_PCT", "15")
    monkeypatch.setenv("CODE_REVIEW_USED_MONTHLY_PCT", "86.5")
    monkeypatch.setattr(cr, "MAX_MONTHLY_PCT", 80)
    assert "месячная квота" in cr.budget_gate()
    monkeypatch.setenv("CODE_REVIEW_USED_WEEKLY_PCT", "nan")
    with pytest.raises(ValueError):
        cr.budget_gate()


@pytest.fixture
def stub_project(monkeypatch, tmp_path):
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda path, name, files: "sys")
    monkeypatch.setattr(cr.crm, "collect_files", lambda path: [("a.py", "x" * 100)])
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "review_part",
                        lambda *a, **kw: pytest.fail("провайдер не должен вызываться"))
    return tmp_path


def test_parts_cap_stops_run(monkeypatch, stub_project):
    monkeypatch.setattr(cr, "MAX_PARTS", 3)
    state = {"projects": {}, "parts_done": 3}
    with pytest.raises(cr.PartBudgetExhausted) as e:
        cr.review_project("p", stub_project, {}, state)
    assert "limit 3" in str(e.value)


def test_below_cap_proceeds_to_provider(monkeypatch, stub_project):
    monkeypatch.setattr(cr, "MAX_PARTS", 3)
    calls = []
    monkeypatch.setattr(cr, "review_part",
                        lambda *a, **kw: calls.append(1) or {"error": "stop here"})
    monkeypatch.setattr(cr.time, "sleep", lambda _s: None)
    state = {"projects": {}, "parts_done": 2}
    cr.review_project("p", stub_project, {}, state)
    assert calls, "партиция при незанятом потолке обязана дойти до провайдера"


def test_zero_cap_disables_the_ceiling(monkeypatch, stub_project):
    monkeypatch.setattr(cr, "MAX_PARTS", 0)
    calls = []
    monkeypatch.setattr(cr, "review_part",
                        lambda *a, **kw: calls.append(1) or {"error": "stop here"})
    monkeypatch.setattr(cr.time, "sleep", lambda _s: None)
    state = {"projects": {}, "parts_done": 9999}
    cr.review_project("p", stub_project, {}, state)
    assert calls, "при выключенном потолке число уже сделанных частей не важно"


def test_default_cap_is_off():
    assert cr.MAX_PARTS == 0


def test_cursor_rotates_queue_to_unreviewed_tail():
    names = ["sample", "web", "worker", "app", "api"]
    assert cr.rotate_queue(names, "app") == ["app", "api", "sample", "web", "worker"]


def test_cursor_ignores_project_dropped_from_registry():
    names = ["a", "b", "c"]
    assert cr.rotate_queue(names, "gone") == names
    assert cr.rotate_queue(names, None) == names


def test_cursor_roundtrip(monkeypatch, tmp_path):
    monkeypatch.setattr(cr, "CURSOR_PATH", tmp_path / "cursor.json")
    assert cr.load_cursor() == (None, None)
    cr.save_cursor("worker")
    assert cr.load_cursor() == ("worker", None)
    cr.save_cursor(None)
    assert cr.load_cursor() == (None, None)


def test_cursor_carries_progress_of_capped_project(monkeypatch, tmp_path):
    monkeypatch.setattr(cr, "CURSOR_PATH", tmp_path / "cursor.json")
    carry = {"sig": "abc123", "n_parts": 17, "done_parts": [1, 2, 3], "stats": {}}
    cr.save_cursor("sample", carry)
    name, back = cr.load_cursor()
    assert name == "sample"
    assert back["done_parts"] == [1, 2, 3]
    assert back["sig"] == "abc123"


def test_capped_run_is_terminal_for_resume():
    rs = _load("runstate", "runstate.py")
    state = rs.new_run("default", "2026-08-29", ["a", "b"], now=0.0)
    state["status"] = "capped"
    assert rs.is_resumable(state, now=10**9) is False
