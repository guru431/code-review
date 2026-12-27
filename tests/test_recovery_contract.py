"""Offline checks for queue and storage boundaries."""
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import coverage_manifest
import crutils
import review_config as config
import runstate
import terminal_ui
from patterns import autopromote, catalog_build, manage, refresh, signatures, store
from review import main as review_main
from workflow import save

batch = importlib.import_module("code-review-cron")


@pytest.fixture
def queue(tmp_path, monkeypatch):
    for name in ("RUN_PATH", "CURSOR_PATH", "LOG_PATH", "SEEN_PATH"):
        monkeypatch.setattr(batch, name, tmp_path / (name + ".json"))
    monkeypatch.setattr(batch, "RAW_DIR", tmp_path / "raw")
    monkeypatch.setattr(batch, "MAX_CHARS", 30)
    monkeypatch.setattr(batch, "MAX_PARTS", 1)
    monkeypatch.setattr(batch, "DATE", "2026-03-10")
    monkeypatch.setattr(batch.time, "time", lambda: 1773160000.0)
    monkeypatch.setattr(batch, "budget_gate", lambda: None)
    monkeypatch.setattr(batch, "load_review_projects", lambda: {"demo": {"path": str(tmp_path)}})
    monkeypatch.setattr(batch.crm, "collect_files", lambda p: [("a.py", "x"*65)])
    monkeypatch.setattr(batch.crm, "effective_system_prompt", lambda *a: "test")
    sent = []
    def answer(label, files, system):
        sent.append(files[0][0])
        return {"elapsed_s": 1.0, "usage": {}, "raw_content": '{"findings":[]}',
                "findings": [], "partial": False, "finish_reason": "stop"}
    monkeypatch.setattr(batch, "review_part", answer)
    return sent


def test_repair_advances_per_slice_and_rechecks_lost_reply(queue):
    for args in ([], ["--repair"], ["--repair"]):
        assert batch.main(args) == 0
    assert len(set(queue)) == 3
    report = json.loads(batch.LOG_PATH.read_text(encoding="utf-8"))
    assert report["coverage"]["complete"]
    proof = report["coverage"]["projects"]["demo"]["files"]["a.py"]["fragments"][1]
    path = batch.RAW_DIR / proof["raw_file"]
    path.write_text("{", encoding="utf-8")
    assert batch.main(["--repair"]) == 0
    assert queue[-1] == queue[1] and len(queue) == 4


def test_cursor_rejects_lost_reply_and_rechecks_quota(queue, monkeypatch):
    assert batch.main([]) == 0
    next(batch.RAW_DIR.glob("*.json")).write_text("{}", encoding="utf-8")
    assert batch.main([]) == 0
    assert queue[0] == queue[1]
    state = runstate.load_run(batch.RUN_PATH)
    state["status"] = "paused"
    runstate.save_run(batch.RUN_PATH, state)
    monkeypatch.setattr(batch, "budget_gate", lambda: "weekly limit")
    monkeypatch.setattr(batch, "provider_retry_delay", lambda: pytest.fail("quota bypass"))
    assert batch.main(["--resume"]) == 0
    assert runstate.load_run(batch.RUN_PATH)["status"] == "paused"


def test_resumed_queue_gets_one_invocation_of_part_budget(queue, monkeypatch):
    answer = batch.review_part

    def rate_limited(*args):
        raise batch.crm.RateLimited(429, None, {})

    monkeypatch.setattr(batch, "review_part", rate_limited)
    assert batch.main([]) == 0
    paused = runstate.load_run(batch.RUN_PATH)
    assert paused["status"] == "paused" and paused["parts_started"] == 1

    monkeypatch.setattr(batch, "review_part", answer)
    monkeypatch.setattr(batch, "provider_retry_delay", lambda: None)
    monkeypatch.setattr(batch.time, "time", lambda: paused["paused_until_ts"] + 1)
    assert batch.main(["--resume"]) == 0
    report = json.loads(batch.LOG_PATH.read_text(encoding="utf-8"))
    assert report["run_id"] == paused["run_id"]
    assert len(queue) == report["parts_started"] == 1
    assert report["coverage"]["status"] == "capped" and not report["coverage"]["complete"]


@pytest.mark.parametrize(("raw", "reasons"), [
    ('{"findings": [', ["invalid_envelope"]),
    ({"findings": []}, ["invalid_envelope"]),
    ('```json\n{"findings": []}\n```', []),
])
def test_reparse_reports_saved_reply_status(tmp_path, capsys, raw, reasons):
    run_id = "a" * 32
    record = {"schema": 1, "id": run_id, "command": "review", "model": "test",
              "started": "2026-03-10T12:00:00", "status": "partial", "report": "",
              "complete": False, "projects": {}, "result": {}, "counts": {},
              "replies": [{"part": 1, "complete": False, "raw_content": raw}]}
    runs = tmp_path / "runs"
    save(runs / f"{run_id}.json", record)

    assert review_main(["--home", str(tmp_path), "reparse", run_id]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {"original_complete": False, "findings": [], "recovered": 0,
                      "rejected": 0, "reasons": reasons}
    report, = (runs / "reparsed").glob("*.json")
    assert json.loads(report.read_text(encoding="utf-8")) == result


def test_repair_uses_root_identity_and_independent_digest(queue, tmp_path, monkeypatch):
    monkeypatch.setattr(batch, "MAX_PARTS", 0)
    batch.main([])
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setattr(batch, "load_review_projects", lambda: {"demo": {"path": str(other)}})
    batch.main(["--repair"])
    assert len(queue) == 6
    row = dict(file="a.py", description="lost", suggestion="fix")
    assert not batch.complete_raw_proof({"finish_reason": "stop", "partial": False,
        "raw_content": "[REDACTED]", "parsed": {"findings": []}, "proof": batch.response_proof([row])})


def test_separate_delivery_and_false_positive_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(batch, "SEEN_PATH", tmp_path / "seen.json")
    seen = {}
    row = dict(file="x.py", description="data loss at 10.1.1.1", severity="P1", category="correctness",
               evidence="erase()", suggestion="write [REDACTED]")
    for mode in ("artifact", "findings"):
        assert batch.persist_part(tmp_path, "x", [row.copy()], seen, mode)["P1"] == 1
    assert (tmp_path / "FINDINGS.md").read_text(encoding="utf-8").count("erase()") == 1


def test_deadline_and_auth_stop_second_attempt(queue, tmp_path, monkeypatch):
    def answer(*args):
        queue.append("sent")
        return {"error": "HTTP Error 401: Unauthorized" if len(queue) == 1 else "OSError: lost"}
    monkeypatch.setattr(batch, "review_part", answer)
    state = runstate.new_run("default", batch.DATE, ["demo"], 1773160000.0)
    state["deadline_ts"] = 1773160001.0
    assert "401" in batch.review_project("demo", tmp_path, {}, state)["error"]
    state["parts_started"] = 0
    with pytest.raises(batch.RunDeadlinePassed):
        batch.review_project("demo", tmp_path, {}, state)
    assert len(queue) == 2


def test_legacy_counts_and_unknown_duplicate_do_not_create_verified_rule():
    verdict = dict(real=True, generalizable=True, title="t", detect="check 文字列",
                   symptom="s", avoid="a", fixed=["X1"])
    data = {"members": [], "fixed": [0], "evidence": []}
    cand = {"title": "demo", "findings": 20, "projects": 2}
    assert autopromote.decide(cand, data, verdict, [], set())["action"] == "pending"
    data["members"] = [0, 1]
    findings = [{"project": p, "file": "a.py", "model": "qwen"} for p in ("a", "b")]
    assert autopromote.decide(cand, data, verdict, findings, set())["action"] == "promote"
    for extra in ({"duplicate_of": "AP-999"}, {"detect": "check X1"}, {"title": "see C2"}):
        assert autopromote.decide(cand, data, verdict | extra, findings, set())["action"] == "pending"


def test_revocation_counts_remaining_projects(monkeypatch, tmp_path):
    monkeypatch.setattr(manage, "ROOT", tmp_path)
    monkeypatch.setattr(manage, "DATA", tmp_path)
    monkeypatch.setattr(manage, "EVIDENCE", tmp_path / "evidence.json")
    monkeypatch.setattr(manage, "INACTIVE", tmp_path / "inactive.json")
    monkeypatch.setattr(manage.extract, "registered_projects", lambda: {})
    sources = [{"project": x, "root": x, "directory": "", "file": "a.py", "hash": x,
                "model": "glm"} for x in ("a", "b", "c")]
    store.save(manage.EVIDENCE, {"AP-003": {"sources": sources, "fixes": [{"root": "b"}]}})
    assert manage.revoke("a")["rules"]["AP-003"]["can_verify"]
    assert "AP-003" in manage.revoke("b")["inactive"]


def test_refresh_writes_good_platform_before_next_envelope_failure(tmp_path, monkeypatch):
    queue = tmp_path / "CANDIDATES.md"
    monkeypatch.setattr(refresh, "CANDIDATES_MD", queue)
    monkeypatch.setattr(refresh, "LOG_PATH", tmp_path / "refresh.log")
    monkeypatch.setattr(signatures, "CANDIDATE_SIG", tmp_path / "candidate.json")
    monkeypatch.setattr(signatures, "CATALOG_SIG", tmp_path / "catalog.json")
    findings = [dict(project="site", model="glm", description=f"failure {i}", file=f"dir/{i}.{suffix}")
                for suffix in ("sh", "py") for i in range(5)]
    monkeypatch.setattr(refresh.extract, "allowed", lambda name: True)
    monkeypatch.setattr(refresh.extract, "collect", lambda *a, **k: findings)
    prompts = []
    def fake(prompt, timeout):
        prompts.append(prompt)
        if len(prompts) == 2:
            assert queue.exists()
            raise IndexError("missing choice")
        return json.dumps({"candidates":[{"title":"Same", "detect":"specific", "member_indices":[0,1]}]})
    assert refresh.main([], llm=fake) == 2
    assert refresh.main([], llm=fake) == 0
    assert len(prompts) == 3 and "python" in prompts[-1]
    candidates = autopromote.parse_candidates(queue.read_text(encoding="utf-8"))
    assert {c["platform"] for c in candidates} == {"bash", "python"}
    assert len(signatures.load_signatures(signatures.CANDIDATE_SIG)) == 2


def test_promotion_retains_queue_on_signature_failure_and_keeps_parallel_refresh(tmp_path, monkeypatch):
    queue = tmp_path / "CANDIDATES.md"
    catalog = tmp_path / "CATALOG.md"
    archive = tmp_path / "archive.md"
    for key, path in (("CANDIDATES_MD", queue), ("CATALOG_MD", catalog), ("ARCHIVE_MD", archive),
                      ("PATTERNS_DIR", tmp_path), ("LOG_PATH", tmp_path / "log")):
        monkeypatch.setattr(autopromote, key, path)
    table = tmp_path / "candidates.json"
    monkeypatch.setattr(signatures, "CANDIDATE_SIG", table)
    monkeypatch.setattr(signatures, "CATALOG_SIG", tmp_path / "rules.json")
    findings = [dict(project=m, file="file.py", model=m, description="failure") for m in ("glm", "qwen")]
    monkeypatch.setattr(autopromote.extract, "collect", lambda *a, **k: findings)
    monkeypatch.setattr(autopromote.extract, "build_fixed_corpus", lambda *a: [])
    monkeypatch.setattr(autopromote, "_allowed", lambda name: True)
    item = dict(title="First", platform="python", detect="issue", projects=["a", "b"], findings=2)
    refresh.append_candidates(queue, [item])
    signatures.save_signatures(table, {"First": signatures.member_hashes([0, 1], findings)})
    original = signatures.save_signatures
    def response(*args):
        refresh.append_candidates(queue, [dict(item, title="Second")])
        original(table, dict(signatures.load_signatures(table), Second=["new"]))
        return '{"verdicts":[{"id":"C1","real":false,"reason":"example"}]}'
    def fail(*args):
        raise OSError("storage failure")
    monkeypatch.setattr(signatures, "save_signatures", fail)
    with pytest.raises(OSError):
        autopromote.main([], llm=response)
    assert "First" in queue.read_text(encoding="utf-8") and not archive.exists()
    monkeypatch.setattr(signatures, "save_signatures", original)
    assert autopromote.main([], llm=response) == 0
    assert "First" not in queue.read_text(encoding="utf-8") and "Second" in queue.read_text(encoding="utf-8")
    assert signatures.load_signatures(table)["Second"] == ["new"]
    assert archive.read_text(encoding="utf-8").count("First") == 1


def test_journal_links_are_rejected_before_delivery(tmp_path, monkeypatch):
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda p: p == tmp_path / "FINDINGS.md" or original(p))
    with pytest.raises(ValueError, match="linked"):
        batch.append_findings_md(tmp_path, "x", [{"file": "a.py"}])
    with pytest.raises(ValueError, match="linked"):
        crutils.cleanup_findings_md(tmp_path)


def test_catalog_compiler_keeps_short_rules_after_oversize_entry():
    rules = catalog_build.parse_catalog(catalog_build.SEED.read_text(encoding="utf-8"))
    rules[0]["title"] = "Long " * 120
    rules[1].update(status="verified", title="short", detect="stale response", counterexample="")
    text = catalog_build.to_known_antipatterns(rules, budget=220)
    assert "AP-001" not in text and "AP-002" in text and len(text) <= 220


@pytest.mark.parametrize(("width", "height"), [(80, 24), (120, 30)])
def test_menu_wraps_and_cycles_without_color(width, height, monkeypatch, capsys):
    monkeypatch.setattr(config, "ru", True, raising=False)
    monkeypatch.setattr(terminal_ui.shutil, "get_terminal_size", lambda *a: (width, height))
    keys = iter(["up", "\r"])
    monkeypatch.setattr(terminal_ui, "key", lambda: next(keys))
    menu = terminal_ui.Terminal(SimpleNamespace(theme="mono", ascii=False))
    path = "длинное/имя/"*18 + "last.py"
    assert menu.screen("demo", ["first", path], 0, lambda i: path) == 1
    assert "last.py" in capsys.readouterr().out
    assert "".join(terminal_ui.wrapped(path, width)) == path
