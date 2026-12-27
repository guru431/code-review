import pytest
from conftest import _load

cr = _load("code_review_cron", "code-review-cron.py")
rs = _load("runstate", "runstate.py")


def _finding(desc, sev="P2", file="a.py"):
    return {"severity": sev, "category": "bug", "file": file,
            "description": desc, "suggestion": "fix it", "evidence": "x = 1"}


def _run(queue):
    state = rs.new_run("default", "2026-08-08", queue, now=1000.0)
    state["deadline_ts"] = float("inf")
    return state


def test_persist_part_writes_findings_and_returns_delta(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    seen = {}
    delta = cr.persist_part(tmp_path, "proj", [_finding("boom", "P1")], seen, "findings")
    assert delta["new"] == 1
    assert delta["P1"] == 1
    text = (tmp_path / "FINDINGS.md").read_text(encoding="utf-8")
    assert "boom" in text
    assert len(seen) == 1


def test_persist_part_dedups_against_seen(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    seen = {}
    cr.persist_part(tmp_path, "proj", [_finding("boom")], seen, "findings")
    delta = cr.persist_part(tmp_path, "proj", [_finding("boom")], seen, "findings")
    assert delta["new"] == 0
    assert (tmp_path / "FINDINGS.md").read_text(encoding="utf-8").count("**What:** boom") == 1


def test_seen_does_not_hide_a_matching_finding_in_another_project(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    seen = {}
    for name in ("one", "two"):
        delta = cr.persist_part(tmp_path, name, [_finding("same error")], seen)
        assert delta["new"] == 1
    assert cr.persist_part(tmp_path, "one", [_finding("same error")], seen)["new"] == 0


def test_default_mode_does_not_mark_findings_seen_before_saving_artifacts(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path / "raw")
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr.crm, "collect_files", lambda _: [("a.py", "x = 1")])
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda *args: "sys")
    monkeypatch.setattr(cr, "review_part", lambda *args: {"findings": [_finding("x")]})

    def fail_write(path, text):
        raise OSError("disk full")

    monkeypatch.setattr(cr, "atomic_write_text", fail_write)
    seen = {}
    with pytest.raises(OSError, match="disk full"):
        cr.review_project("demo", tmp_path, seen, _run(["demo"]))
    assert seen == {}
    assert not cr.SEEN_PATH.exists()


def test_persist_part_suppresses_false_positive(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    seen = {}
    delta = cr.persist_part(tmp_path, "proj", [dict(_finding("ключ REDACTED торчит"),
                                                        category="security", evidence="[REDACTED]")], seen)
    assert delta["total"] == 1
    assert delta["after_suppress"] == 0
    assert delta["new"] == 0


_EXISTING_MD = (
    "# Findings — sample\nшапка проекта\n\n"
    "## 2026-09-20 · code-review role:review: старое [P1]\n"
    "**Context:** auto-cron, file old.py:1, category=bug\n"
    "**What:** старое\n**Proposal:** x\n**Status:** open\n\n"
)


def test_artifact_mode_leaves_findings_md_untouched_but_registers_seen(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    md = tmp_path / "FINDINGS.md"
    md.write_bytes(_EXISTING_MD.encode("utf-8"))
    before = md.read_bytes()
    seen = {}
    delta = cr.persist_part(tmp_path, "sample", [_finding("boom", "P1"),
                                                  _finding("bam", "P3")],
                            seen, "artifact")
    assert md.read_bytes() == before
    assert (delta["new"], delta["P1"], delta["P3"]) == (2, 1, 1)
    assert len(seen) == 2 and (tmp_path / "seen.json").exists()
    again = cr.persist_part(tmp_path, "sample", [_finding("boom", "P1")], seen, "artifact")
    assert again["new"] == 0


def test_artifact_mode_dedups_against_existing_findings_md(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    (tmp_path / "FINDINGS.md").write_text(_EXISTING_MD, encoding="utf-8")
    old = _finding("старое", "P1", file="old.py")
    delta = cr.persist_part(tmp_path, "sample", [old], {}, "artifact")
    assert delta["new"] == 0


def test_artifact_mode_without_findings_md_does_not_create_it(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    cr.persist_part(tmp_path, "sample", [_finding("boom")], {}, "artifact")
    assert not (tmp_path / "FINDINGS.md").exists()


def test_review_output_requires_explicit_opt_in_to_modify_files(monkeypatch):
    assert cr.review_output({}) == "artifact"
    assert cr.review_output(None) == "artifact"
    assert cr.review_output({"review_output": "artifact"}) == "artifact"
    assert cr.review_output({"review_output": "artefact"}) == "artifact"
    assert cr.review_output({"review_output": "findings"}) == "findings"
    monkeypatch.setattr(cr, "DEFAULT_OUTPUT", "findings")
    assert cr.review_output({}) == "findings"
    assert cr.review_output({"review_output": "artifact"}) == "artifact"


def test_review_project_artifact_mode_end_to_end(tmp_path, monkeypatch):
    proj = tmp_path / "sample"
    proj.mkdir()
    closed = _EXISTING_MD + ("## 2026-09-21 · закрытое [P3]\n**Context:** c\n"
                             "**What:** w\n**Status:** done\n\n")
    (proj / "FINDINGS.md").write_text(closed, encoding="utf-8")
    before = (proj / "FINDINGS.md").read_bytes()
    raw = tmp_path / "raw"
    raw.mkdir()
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: [("a.py", "x = 1")])
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", raw)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "review_part", lambda label, pf, s: {
        "elapsed_s": 1.0, "usage": {}, "raw_content": "{}",
        "findings": [_finding("новое", "P1")]})

    state = _run(["sample"])
    cr.review_project("sample", proj, {}, state)

    assert (proj / "FINDINGS.md").read_bytes() == before
    entry = state["projects"]["sample"]
    assert entry["review_output"] == "artifact" and entry["stats"]["P1"] == 1
    import json
    dump = json.loads(next(raw.glob("sample*.json")).read_text(encoding="utf-8"))
    assert dump["review_output"] == "artifact"
    assert [f["description"] for f in dump["parsed"]["findings"]] == ["новое"]


def test_digest_names_artifact_project_on_its_own_line(monkeypatch):
    sent = []
    monkeypatch.setattr(cr, "_split_telegram", lambda msg: sent.append(msg) or [])
    monkeypatch.setattr(cr.coverage_manifest, "run_manifest", lambda *a: {
        "parts": {"reviewed": 1, "total": 1}, "files_reviewed": 1, "complete": True})
    state = _run(["sample", "proj"])
    stats = dict(rs._EMPTY_STATS)
    state["projects"]["sample"] = {"review_output": "artifact",
                                    "stats": {**stats, "P1": 2, "P3": 1}}
    state["projects"]["proj"] = {"stats": {**stats, "P2": 1}}
    cr.send_telegram_digest(state, None, [])
    msg = sent[0]
    assert "новые находки P1=2 P2=1 P3=1" in msg
    assert "sample: 3 новых (P1=2 P2=0 P3=1), в FINDINGS не пишутся" in msg


def test_review_project_rechecks_done_parts_without_proof(tmp_path, monkeypatch):
    files = [(f"f{i}.py", "x" * 199_900) for i in range(3)]
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: files)
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")

    seen_parts = []

    def fake_review_part(label, part_files, system):
        seen_parts.append(label)
        return {"elapsed_s": 1.0, "usage": {}, "raw_content": "[]", "findings": []}

    monkeypatch.setattr(cr, "review_part", fake_review_part)

    state = _run(["proj"])
    sig = rs.partition_sig(files, cr.MAX_CHARS)
    entry = rs.project_entry(state, "proj", sig, 3)
    entry["done_parts"] = [1, 2]

    cr.review_project("proj", tmp_path, {}, state)

    assert len(seen_parts) == 3
    assert "part 3/3" in seen_parts[-1]


def test_review_project_propagates_ratelimited(tmp_path, monkeypatch):
    files = [("a.py", "x" * 100)]
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: files)
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")

    def boom(label, part_files, system):
        raise cr.crm.RateLimited(429, 60.0, {})

    monkeypatch.setattr(cr, "review_part", boom)

    state = _run(["proj"])
    try:
        cr.review_project("proj", tmp_path, {}, state)
        assert False, "ожидался RateLimited"
    except cr.crm.RateLimited as e:
        assert e.code == 429


def test_state_write_failure_is_not_a_project_error(tmp_path, monkeypatch):
    files = [(f"f{i}.py", "x" * 199_900) for i in range(2)]
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: files)
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "review_part", lambda label, pf, s: {
        "elapsed_s": 1.0, "usage": {}, "raw_content": "[]", "findings": []})

    def locked(path, state):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(cr.runstate, "save_run", locked)
    state = _run(["proj"])
    res = cr.review_project("proj", tmp_path, {}, state)
    assert "error" not in res
    assert state["projects"]["proj"]["done_parts"] == [1, 2]


def test_review_project_marks_parts_progressively(tmp_path, monkeypatch):
    files = [(f"f{i}.py", "x" * 199_900) for i in range(2)]
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: files)
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "review_part", lambda label, pf, s: {
        "elapsed_s": 2.0, "usage": {}, "raw_content": "[]",
        "findings": [_finding(f"issue {label}")],
    })

    state = _run(["proj"])
    cr.review_project("proj", tmp_path, {}, state)

    entry = state["projects"]["proj"]
    assert entry["done_parts"] == [1, 2]
    assert entry["stats"]["new"] == 2
    assert entry["stats"]["elapsed_s"] == 4.0


def _gateway_answer(content, finish_reason="stop"):
    return {"elapsed_s": 1.0, "response": {
        "model": "review", "usage": {},
        "choices": [{"message": {"content": content}, "finish_reason": finish_reason}]}}


def test_review_part_empty_answer_is_an_error(monkeypatch):
    monkeypatch.setattr(cr.crm, "call_gateway",
                        lambda spec, s, u: _gateway_answer("", "length"))
    res = cr.review_part("проекта `p`", [("a.py", "x = 1")], "sys")
    assert res.get("unanswered") is True
    assert "finish_reason=length" in res["error"]
    assert not cr.is_infra_error(res["error"])


def test_review_part_unparsed_answer_is_an_error(monkeypatch):
    monkeypatch.setattr(cr.crm, "call_gateway",
                        lambda spec, s, u: _gateway_answer("Замечаний нет, всё хорошо."))
    res = cr.review_part("проекта `p`", [("a.py", "x = 1")], "sys")
    assert res.get("unanswered") is True and "unparseable" in res["error"]


def test_review_part_passes_finish_reason_and_partial(monkeypatch):
    monkeypatch.setattr(cr.crm, "call_gateway",
                        lambda spec, s, u: _gateway_answer('{"findings": []}'))
    res = cr.review_part("проекта `p`", [("a.py", "x = 1")], "sys")
    assert res["findings"] == [] and res["finish_reason"] == "stop" and res["partial"] is False


def test_unanswered_part_is_not_done_but_rest_of_project_proceeds(tmp_path, monkeypatch):
    files = [(f"f{i}.py", "x" * 199_900) for i in range(2)]
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: files)
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr.time, "sleep", lambda _s: None)
    calls = []

    def fake_review_part(label, pf, s):
        calls.append(label)
        if "part 1/2" in label:
            return {"error": "UnansweredPart: пустой ответ, finish_reason=length",
                    "unanswered": True, "finish_reason": "length"}
        return {"elapsed_s": 1.0, "usage": {}, "raw_content": "{}", "findings": []}

    monkeypatch.setattr(cr, "review_part", fake_review_part)
    state = _run(["proj"])
    res = cr.review_project("proj", tmp_path, {}, state)

    entry = state["projects"]["proj"]
    assert entry["done_parts"] == [2]
    assert "1" not in entry["coverage"]["parts"]
    assert entry["unanswered"] == {"1": "length"}
    assert "UnansweredPart" in res["error"]
    assert sum("part 1/2" in c for c in calls) == 2


def test_review_part_unanswered_keeps_usage_and_reasoning_tail(monkeypatch):
    answer = _gateway_answer("", "stop")
    answer["response"]["usage"] = {"completion_tokens": 7}
    answer["response"]["choices"][0]["message"]["reasoning_content"] = "r" * 5000 + "КОНЕЦ"
    monkeypatch.setattr(cr.crm, "call_gateway", lambda spec, s, u: answer)
    res = cr.review_part("проекта `p`", [("a.py", "x = 1")], "sys")
    assert res["usage"] == {"completion_tokens": 7}
    assert res["reasoning_tail"].endswith("КОНЕЦ") and len(res["reasoning_tail"]) < 5000


def test_unanswered_part_dump_goes_to_raw_dir(tmp_path, monkeypatch):
    import json
    raw = tmp_path / "code-review-cron_raw"
    raw.mkdir()
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: [("a.py", "x = 1")])
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(cr, "RAW_DIR", raw)
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "DATE", "2026-10-24")
    monkeypatch.setattr(cr.time, "sleep", lambda _s: None)
    monkeypatch.setattr(cr, "review_part", lambda label, pf, s: {
        "error": "UnansweredPart: пустой ответ, finish_reason=stop", "unanswered": True,
        "finish_reason": "stop", "usage": {"completion_tokens": 7},
        "reasoning_tail": "<tool_call>", "content_tail": ""})

    cr.review_project("proj", tmp_path, {}, _run(["proj"]))

    dump_path = next(raw.glob("proj_2026-10-24_p1of1_*.unanswered.json"))
    dump = json.loads(dump_path.read_text(encoding="utf-8"))
    assert dump["usage"] == {"completion_tokens": 7}
    assert dump["reasoning_tail"] == "" and dump["finish_reason"] == "stop"
    assert dump["provider"] == "gateway" and dump["timestamp"]


def test_persist_part_normalizes_model_severity(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "SEEN_PATH", tmp_path / "seen.json")
    seen = {}
    raw = [_finding("a", "p1"), _finding("b", "P0"), _finding("c", "critical"),
           _finding("d", " p2 "), _finding("e", "whatever"), _finding("f", None)]
    delta = cr.persist_part(tmp_path, "proj", raw, seen, "findings")
    assert (delta["P1"], delta["P2"], delta["P3"]) == (3, 1, 2)
    assert set(delta) == {"total", "after_suppress", "new", "P1", "P2", "P3"}
    assert {v["sev"] for v in seen.values()} <= {"P1", "P2", "P3"}
    text = (tmp_path / "FINDINGS.md").read_text(encoding="utf-8")
    assert "[p1]" not in text and "[critical]" not in text


def test_review_project_stops_at_deadline_before_provider(tmp_path, monkeypatch):
    monkeypatch.setattr(cr.crm, "collect_files", lambda p: [("a.py", "x" * 100)])
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda p, n, f: "sys")
    monkeypatch.setattr(cr, "RUN_PATH", tmp_path / "run.json")
    monkeypatch.setattr(cr, "review_part",
                        lambda *a: pytest.fail("после дедлайна провайдер не вызывается"))
    state = _run(["proj"])
    state["deadline_ts"] = 0.0
    with pytest.raises(cr.RunDeadlinePassed):
        cr.review_project("proj", tmp_path, {}, state)
