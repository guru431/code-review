import pytest
from conftest import _load

cr = _load("code_review_cron", "code-review-cron.py")
rs = _load("runstate", "runstate.py")


@pytest.fixture(autouse=True)
def isolated_scheduler(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    monkeypatch.setattr(cr, "TELEGRAM_ENABLED", True)
    monkeypatch.setattr(cr.config, "notify", lambda message: True)
    monkeypatch.setattr(cr, "boot_ts", lambda: None)
    monkeypatch.setattr(cr.time, "time", lambda: _SAT)
    monkeypatch.setattr(cr, "FORCE", False)
    monkeypatch.setattr(cr, "TAKEOVER", False)
    monkeypatch.setattr(cr, "BIWEEKLY", False)


def _no_budget_gate(monkeypatch):
    monkeypatch.setattr(cr, "budget_gate", lambda: None)


def _freeze_isoweek(monkeypatch, week):
    import datetime as _dt

    class _FrozenDatetime(_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return _dt.datetime(2026, 8, 10) + _dt.timedelta(weeks=week - 33)

    monkeypatch.setattr(cr, "datetime", _FrozenDatetime)


def _state(tmp_path, queue, completed=(), errors=None, skipped=None):
    st = rs.new_run("default", "2026-08-08", list(queue), now=1000.0)
    st["completed"] = list(completed)
    st["errors"] = dict(errors or {})
    st["skipped"] = dict(skipped or {})
    cr.RUN_PATH = tmp_path / "run.json"
    cr.LOG_PATH = tmp_path / "run.log"
    cr.SEEN_PATH = tmp_path / "seen.json"
    cr.CURSOR_PATH = tmp_path / "cursor.json"
    return st


def test_summary_from_state_shapes_entries(tmp_path):
    st = _state(tmp_path, ["a", "b", "c"], completed=["a", "b", "c"],
                errors={"b": "HTTPError: 500"}, skipped={"c": "not-code"})
    summary = dict(cr.summary_from_state(st))
    assert "new" in summary["a"]
    assert summary["b"] == {"error": "HTTPError: 500"}
    assert summary["c"] == {"skipped": "not-code"}


def test_finalize_done_sends_one_digest(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(cr, "send_telegram_digest", lambda s, d, r: sent.append((s, d, r)))
    st = _state(tmp_path, ["a"], completed=["a"])
    rc = cr.finalize(st, "done")
    assert rc == 0
    assert len(sent) == 1
    assert st["status"] == "done"


def test_finalize_abandoned_reports_remaining_and_returns_1(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(cr, "send_telegram_digest", lambda s, d, r: sent.append((s, d, r)))
    st = _state(tmp_path, ["a", "b"], completed=["a"])
    rc = cr.finalize(st, "abandoned")
    assert rc == 1
    assert sent[0][2] == ["b"]
    assert st["status"] == "abandoned"


def test_finalize_abandoned_moves_cursor_to_unreviewed_tail(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "send_telegram_digest", lambda s, d, r: None)
    st = _state(tmp_path, ["a", "b", "c"], completed=["a"])
    cr.finalize(st, "abandoned")
    assert cr.load_cursor()[0] == "b"


def test_finalize_degraded_returns_1(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "send_telegram_digest", lambda s, d, r: None)
    cr.ERROR_RATE_THRESHOLD = 0.5
    cr.MIN_ATTEMPTED = 3
    st = _state(tmp_path, list("abcd"), completed=list("abcd"),
                errors={"a": "HTTPError: 500", "b": "HTTPError: 500", "c": "HTTPError: 500"})
    assert cr.finalize(st, "done") == 1


def test_resume_noop_when_no_state(tmp_path, monkeypatch):
    cr.RUN_PATH = tmp_path / "absent.json"
    monkeypatch.setattr(cr.time, "time", lambda: 1_794_636_000.0)
    calls = []
    monkeypatch.setattr(cr, "finalize", lambda s, st: calls.append(st) or 0)
    assert cr.main(["--resume"]) == 0
    assert calls == []


def test_resume_recovers_missed_start_after_quota_reset(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    monkeypatch.setattr(cr.config, "WEEKLY_TASK", "ExampleReview")
    monkeypatch.setattr(cr.config, "SCHEDULE_TIMEZONE", "UTC")
    now = datetime(2026, 11, 14, 12, tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr(cr.time, "time", lambda: now)
    monkeypatch.setattr(cr, "FORCE", False)
    monkeypatch.setattr(cr, "BIWEEKLY", False)
    st = _state(tmp_path, ["old"], completed=["old"])
    st["status"] = "done"
    rs.save_run(cr.RUN_PATH, st)
    notices = []
    monkeypatch.setattr(cr, "send_telegram_note", lambda message: notices.append(message) or True)
    gate_calls = []
    monkeypatch.setattr(cr, "budget_gate", lambda: gate_calls.append(1) or "monthly 100%")

    assert cr.main(["--resume"]) == 0
    assert gate_calls == [1]
    assert rs.load_run(cr.RUN_PATH) == st
    assert len(notices) == 1 and "monthly 100%" in notices[0]
    assert cr.main(["--resume"]) == 0
    assert len(notices) == 1

    monkeypatch.setattr(cr, "budget_gate", lambda: gate_calls.append(1))
    import types
    launches = []

    def start_task(args, **kwargs):
        launches.append(args)
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(cr.subprocess, "run", start_task)
    assert cr.main(["--resume"]) == 0
    assert launches == [["schtasks", "/run", "/tn", "ExampleReview"]]
    assert rs.load_run(cr.RUN_PATH) == st

    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    touched = []

    def pause(name, path, seen, state, output="findings"):
        touched.append(name)
        raise cr.crm.RateLimited(429, 120.0, {})

    monkeypatch.setattr(cr, "review_project", pause)
    assert cr.main([]) == 0
    assert gate_calls == [1, 1, 1, 1]
    assert touched == ["a"]
    back = rs.load_run(cr.RUN_PATH)
    assert back["started_ts"] == now
    assert back["status"] == "paused"
    assert back["queue"] == ["a", "b", "c"]


def test_resume_noop_while_main_run_is_fresh(tmp_path, monkeypatch):
    st = _state(tmp_path, ["a"])
    st["status"] = "running"
    st["heartbeat_ts"] = cr.time.time()
    rs.save_run(cr.RUN_PATH, st)
    monkeypatch.setattr(cr, "provider_retry_delay",
                        lambda: (_ for _ in ()).throw(AssertionError("не должно вызываться")))
    assert cr.main(["--resume"]) == 0


def test_resume_picks_up_running_orphaned_by_reboot(tmp_path, monkeypatch):
    st = _state(tmp_path, ["a"])
    st["status"] = "running"
    now = cr.time.time()
    st["heartbeat_ts"] = now - 600
    st["deadline_ts"] = now + 100_000
    rs.save_run(cr.RUN_PATH, st)
    monkeypatch.setattr(cr, "boot_ts", lambda: now - 300)
    probed = []
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: probed.append(1) or 1800)
    assert cr.main(["--resume"]) == 0
    assert probed == [1]


def test_resume_after_reboot_checks_interrupted_project_before_earlier_gaps(tmp_path, monkeypatch):
    state = _state(tmp_path, ["a", "b", "c"], errors={"a": "UnansweredPart: earlier gap"})
    state.update(status="running", active_project="b", heartbeat_ts=_SAT - 600,
                 deadline_ts=_SAT + 100_000)
    rs.save_run(cr.RUN_PATH, state)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "boot_ts", lambda: _SAT - 300)
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: None)
    calls = []

    def review(name, path, seen, running, output):
        assert running["active_project"] == name
        calls.append(name)
        return {"parts": 1}

    monkeypatch.setattr(cr, "review_project", review)
    assert cr.main(["--resume"]) == 0
    assert calls == ["b", "c", "a"]
    assert "active_project" not in rs.load_run(cr.RUN_PATH)


def test_resume_finalizes_past_deadline(tmp_path, monkeypatch):
    st = _state(tmp_path, ["a", "b"], completed=["a"])
    st["status"] = "paused"
    st["deadline_ts"] = cr.time.time() - 10
    rs.save_run(cr.RUN_PATH, st)
    got = {}

    def fake_finalize(s, status):
        got["status"] = status
        return 1

    monkeypatch.setattr(cr, "finalize", fake_finalize)
    monkeypatch.setattr(cr, "provider_retry_delay",
                        lambda: (_ for _ in ()).throw(AssertionError("не должно вызываться")))
    assert cr.main(["--resume"]) == 1
    assert got["status"] == "abandoned"


def test_resume_waits_when_probe_still_limited(tmp_path, monkeypatch):
    _frozen_clock(monkeypatch)
    st = _state(tmp_path, ["a"])
    st["status"] = "paused"
    st["deadline_ts"] = _SAT + 100_000
    rs.save_run(cr.RUN_PATH, st)
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: 1800)
    assert cr.main(["--resume"]) == 0
    back = rs.load_run(cr.RUN_PATH)
    assert back["status"] == "paused"
    assert back["paused_until_ts"] == _SAT + 1800


def test_scheduled_resume_rechecks_state_after_waiting(tmp_path, monkeypatch):
    now = _SAT
    monkeypatch.setattr(cr.time, "time", lambda: now)
    st = _state(tmp_path, ["a"])
    st.update(status="paused", paused_until_ts=now + 600, deadline_ts=now + 3600)
    rs.save_run(cr.RUN_PATH, st)

    def resume_in_another_process(seconds):
        nonlocal now
        now += seconds
        st.update(status="running", heartbeat_ts=now, paused_until_ts=0)
        rs.save_run(cr.RUN_PATH, st)

    monkeypatch.setattr(cr.time, "sleep", resume_in_another_process)
    monkeypatch.setattr(cr, "boot_ts", lambda: None)
    monkeypatch.setattr(cr, "provider_retry_delay", _fail("прогон уже идёт"))
    assert cr.main(["--resume", "--wait-for-pause"]) == 0
    assert now == _SAT + 600
    assert rs.load_run(cr.RUN_PATH) == st


def _registry_of_three(tmp_path):
    import json as _json

    reg = tmp_path / "registry.json"
    reg.write_text(_json.dumps({"projects": {
        "a": {"path": str(tmp_path)},
        "b": {"path": str(tmp_path)},
        "c": {"path": str(tmp_path)},
    }}), encoding="utf-8")
    return reg


def test_main_pauses_on_ratelimited_without_touching_rest_of_queue(tmp_path, monkeypatch):
    import json as _json

    _freeze_isoweek(monkeypatch, 33)
    reg = tmp_path / "registry.json"
    reg.write_text(_json.dumps({"projects": {
        "a": {"path": str(tmp_path)},
        "b": {"path": str(tmp_path)},
        "c": {"path": str(tmp_path)},
    }}), encoding="utf-8")

    st = _state(tmp_path, [])
    monkeypatch.setattr(cr, "REGISTRY", reg)
    monkeypatch.setattr(cr, "finalize", lambda s, status: (_ for _ in ()).throw(
        AssertionError("finalize не должен вызываться при паузе")))

    touched = []

    def boom(name, path, seen, state, output="findings"):
        touched.append(name)
        raise cr.crm.RateLimited(429, 120.0, {})

    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "review_project", boom)

    assert cr.main([]) == 0
    assert touched == ["a"]
    back = rs.load_run(cr.RUN_PATH)
    assert back["status"] == "paused"
    assert back["paused_until_ts"] > cr.time.time() + 60
    assert rs.remaining_projects(back) == ["a", "b", "c"]


def test_main_pauses_on_gateway_401_and_alerts_once(tmp_path, monkeypatch):
    import urllib.error

    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    _state(tmp_path, [])
    monkeypatch.setattr(cr, "finalize", _fail("прогон не закрывается на 401"))
    notes = []
    monkeypatch.setattr(cr, "send_telegram_note", notes.append)
    touched = []

    def returns_401(name, path, seen, state, output="findings"):
        touched.append(name)
        return {"error": "HTTPError: HTTP Error 401: Unauthorized"}

    monkeypatch.setattr(cr, "review_project", returns_401)
    assert cr.main([]) == 0
    assert touched == ["a"]
    st = rs.load_run(cr.RUN_PATH)
    assert st["status"] == "paused" and st["paused_until_ts"] > _SAT
    assert rs.remaining_projects(st) == ["a", "b", "c"]
    assert "a" not in st["errors"]
    assert len(notes) == 1 and "шлюз отклонил ключ" in notes[0]

    st["paused_until_ts"] = 0.0
    rs.save_run(cr.RUN_PATH, st)
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: None)

    def raises_403(name, *a, **k):
        raise urllib.error.HTTPError("https://example.invalid", 403, "Forbidden", {}, None)

    monkeypatch.setattr(cr, "review_project", raises_403)
    assert cr.main(["--resume"]) == 0
    back = rs.load_run(cr.RUN_PATH)
    assert back["status"] == "paused"
    assert rs.remaining_projects(back) == ["a", "b", "c"]
    assert len(notes) == 1


def test_biweekly_gate_makes_even_week_a_full_noop(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "BIWEEKLY", True)
    _no_budget_gate(monkeypatch)
    _freeze_isoweek(monkeypatch, 34)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    _state(tmp_path, [])
    monkeypatch.setattr(cr, "review_project", lambda *a: (_ for _ in ()).throw(
        AssertionError("в off-неделю проекты не ревьюятся")))
    monkeypatch.setattr(cr, "finalize", lambda s, status: (_ for _ in ()).throw(
        AssertionError("в off-неделю прошлый прогон не закрывается")))

    assert cr.main([]) == 0
    assert not cr.RUN_PATH.exists()


def test_biweekly_gate_is_bypassed_by_force(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "BIWEEKLY", True)
    _freeze_isoweek(monkeypatch, 34)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "FORCE", True)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    _state(tmp_path, [])

    touched = []
    monkeypatch.setattr(cr, "review_project", lambda name, *a: (
        touched.append(name), (_ for _ in ()).throw(cr.crm.RateLimited(429, 120.0, {})))[0])

    assert cr.main([]) == 0
    assert touched == ["a"]


def test_probe_honors_longer_retry_after(tmp_path, monkeypatch):
    st = _state(tmp_path, ["a"])
    st.update(status="paused", deadline_ts=_SAT + 100_000)
    rs.save_run(cr.RUN_PATH, st)
    _no_budget_gate(monkeypatch)

    def boom(spec, system, user):
        raise cr.crm.RateLimited(429, 45 * 60, {})

    monkeypatch.setattr(cr.crm, "call_gateway", boom)
    assert cr.main(["--resume"]) == 0
    assert rs.load_run(cr.RUN_PATH)["paused_until_ts"] == _SAT + 45 * 60


def test_gateway_budget_pause_preserves_queue_and_alerts_once(tmp_path, monkeypatch):
    notes = []
    _no_budget_gate(monkeypatch)
    _state(tmp_path, [])
    monkeypatch.setattr(cr.config, "notify", lambda message: notes.append(message) or True)
    touched = []

    def blocked(*args):
        raise cr.crm.RateLimited(422, None, {}, budget=True)

    def review(name, *args):
        touched.append(name)
        blocked()

    monkeypatch.setattr(cr, "review_project", review)
    assert cr.main([]) == 0
    state = rs.load_run(cr.RUN_PATH)
    assert state["status"] == "paused"
    assert state["completed"] == []
    assert touched == ["a"]
    assert "HTTP 422" in notes[0] and "Проектов в очереди: 3" in notes[0]
    monkeypatch.setattr(cr.time, "time", lambda: state["paused_until_ts"])
    monkeypatch.setattr(cr.crm, "call_gateway", blocked)
    assert cr.main(["--resume"]) == 0
    assert len(notes) == 1 and touched == ["a"]


def test_probe_returns_no_delay_on_success(monkeypatch):
    monkeypatch.setattr(cr.crm, "call_gateway",
                        lambda spec, system, user: {"elapsed_s": 0.1, "response": {}})
    assert cr.provider_retry_delay() is None


_SAT = 1_789_801_200.0


def _frozen_clock(monkeypatch, ts=_SAT):
    monkeypatch.setattr(cr.time, "time", lambda: ts)


def _no_telegram(monkeypatch):
    sent = []
    monkeypatch.setattr(cr, "send_telegram_digest", lambda s, d, r: sent.append(r))
    return sent


def _fail(msg):
    def boom(*a, **k):
        raise AssertionError(msg)
    return boom


def test_manual_start_does_not_close_live_run(tmp_path, monkeypatch):
    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    monkeypatch.setattr(cr, "FORCE", True)
    st = _state(tmp_path, ["a", "b", "c"], completed=["a"])
    st["status"] = "running"
    st["heartbeat_ts"] = _SAT - 600
    rs.save_run(cr.RUN_PATH, st)
    monkeypatch.setattr(cr, "finalize", _fail("живой прогон не закрывается"))
    monkeypatch.setattr(cr, "review_project", _fail("второй процесс не запускается"))

    assert cr.main([]) == 0
    back = rs.load_run(cr.RUN_PATH)
    assert back["heartbeat_ts"] == _SAT - 600 and back["completed"] == ["a"]


def test_takeover_overrides_live_run(tmp_path, monkeypatch):
    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    monkeypatch.setattr(cr, "FORCE", True)
    monkeypatch.setattr(cr, "TAKEOVER", True)
    st = _state(tmp_path, ["a", "b", "c"])
    st["status"] = "running"
    st["heartbeat_ts"] = _SAT - 600
    rs.save_run(cr.RUN_PATH, st)
    touched = []

    def stop(name, *a):
        touched.append(name)
        raise cr.crm.RateLimited(429, 60.0, {})

    monkeypatch.setattr(cr, "review_project", stop)
    assert cr.main([]) == 0
    assert touched == ["a"]


def test_infra_failure_pauses_run_and_resume_clears_the_error(tmp_path, monkeypatch):
    import json as _json

    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    _state(tmp_path, [])
    sent = _no_telegram(monkeypatch)
    gateway = {"down": True}

    def fake_review(name, path, seen, state, output="findings"):
        if name == "b" and gateway["down"]:
            return {"error": "URLError: <urlopen error [WinError 10061]>"}
        return {"parts": 1}

    monkeypatch.setattr(cr, "review_project", fake_review)
    assert cr.main([]) == 0
    st = rs.load_run(cr.RUN_PATH)
    assert st["status"] == "paused"
    assert rs.remaining_projects(st) == ["b"]
    assert sent == []

    now = _SAT + 16 * 60
    slept = []

    def wait(seconds):
        nonlocal now
        slept.append(seconds)
        now += seconds
        gateway["down"] = False

    monkeypatch.setattr(cr.time, "time", lambda: now)
    monkeypatch.setattr(cr.time, "sleep", wait)
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: 1800 if gateway["down"] else None)
    assert cr.main(["--resume", "--wait-for-pause"]) == 0

    assert slept == [14 * 60]
    assert now == st["paused_until_ts"] == _SAT + 30 * 60

    back = rs.load_run(cr.RUN_PATH)
    assert back["status"] == "done" and "b" not in back["errors"]
    report = _json.loads(cr.LOG_PATH.read_text(encoding="utf-8"))
    assert dict(report["summary"])["b"] == {"new": []}
    assert "error" not in report["coverage"]["projects"]["b"]


def test_infra_retries_are_limited(tmp_path, monkeypatch):
    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    st = _state(tmp_path, ["a", "b", "c"], completed=["a", "c"],
                errors={"b": "TimeoutError: timed out"})
    st["status"] = "paused"
    st["deadline_ts"] = _SAT + 86_400
    st["infra_pauses"] = cr.INFRA_RETRY_WINDOWS
    rs.save_run(cr.RUN_PATH, st)
    _no_telegram(monkeypatch)
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: None)
    monkeypatch.setattr(cr, "review_project",
                        lambda *a: {"error": "TimeoutError: timed out"})

    assert cr.main(["--resume"]) == 1  # exhausted retries leave incomplete coverage
    assert rs.load_run(cr.RUN_PATH)["status"] == "done"
    assert cr.load_cursor()[0] == "b"


def test_carried_project_does_not_resurface_old_findings(tmp_path, monkeypatch):
    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    _state(tmp_path, [])
    cr.save_cursor("b", {"sig": "s", "n_parts": 3, "done_parts": [1, 2],
                         "stats": {"total": 9, "after_suppress": 7, "new": 5,
                                   "P1": 2, "P2": 3, "P3": 0, "elapsed_s": 12.0}})
    entry_at_start = {}

    def fake_review(name, path, seen, state, output="findings"):
        entry_at_start.update(state["projects"][name])
        raise cr.crm.RateLimited(429, 60.0, {})

    monkeypatch.setattr(cr, "review_project", fake_review)
    assert cr.main([]) == 0
    assert entry_at_start["done_parts"] == [1, 2]
    assert entry_at_start["stats"] == rs._EMPTY_STATS


def test_deadline_mid_queue_abandons_run(tmp_path, monkeypatch):
    _frozen_clock(monkeypatch)
    _no_budget_gate(monkeypatch)
    monkeypatch.setattr(cr, "REGISTRY", _registry_of_three(tmp_path))
    _state(tmp_path, [])
    got = {}

    def fake_finalize(state, status):
        got["status"], got["remaining"] = status, rs.remaining_projects(state)
        return 1

    def fake_review(name, path, seen, state, output="findings"):
        if name == "b":
            raise cr.RunDeadlinePassed("дедлайн прогона прошёл")
        return {"parts": 1}

    monkeypatch.setattr(cr, "finalize", fake_finalize)
    monkeypatch.setattr(cr, "review_project", fake_review)
    assert cr.main([]) == 1
    assert got == {"status": "abandoned", "remaining": ["b", "c"]}
