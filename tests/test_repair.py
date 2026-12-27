"""Coverage regressions: omitted sources, truncated answers and incremental repair."""
import json
import pytest

import coverage_manifest as cm
from source_chunks import slice_info, split_sources
from conftest import _load

cr = _load("code_review_repair", "code-review-cron.py")


def test_collector_includes_native_build_and_large_sources_without_exposing_data(tmp_path):
    keep = ["app.swift", "run.vbs", "Main.java", "style.css", "probe.pl", "Dockerfile",
            "Makefile", "big.py", "schema.sql", "app.mjs", "agent.pyw", "Dockerfile.worker", "radio.liq"]
    for name in keep + ["large.json", "secrets/key.swift", ".env.swift"]:
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x" * 310_000 if name in ("big.py", "schema.sql", "large.json") else "x = 1\n", encoding="utf-8")
    assert {p.name for p in tmp_path.iterdir() if cr.crm._passes_filter(p, root=tmp_path)} == set(keep)
    assert not cr.crm._passes_filter(tmp_path / "secrets/key.swift", root=tmp_path)
    for name in ("app.service", "app.timer", "build.gradle", "app.jinja", "requirements.in"):
        path = tmp_path / name
        path.write_text("example", encoding="utf-8")
        assert cr.crm._passes_filter(path, root=tmp_path)
    hook = tmp_path / ".githooks/pre-commit"
    hook.parent.mkdir()
    hook.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    assert cr.crm._passes_filter(hook, root=tmp_path)
    scratch = tmp_path / ".tmp/recovery.py"
    scratch.parent.mkdir()
    scratch.write_text("x = 1", encoding="utf-8")
    assert not cr.crm._passes_filter(scratch, root=tmp_path)


def test_source_slices_are_lossless_and_coverage_requires_every_slice():
    text = "первая строка\n" + "x" * 150 + "\nпоследняя\n"
    chunks = split_sources([("demo/app.py", text)], 50)
    assert "".join(content for _, content in chunks) == text
    assert all(len(content) <= 50 for _, content in chunks)
    assert all(slice_info(rel)[0] == "demo/app.py" for rel, _ in chunks)
    entry = {"n_parts": len(chunks)}
    cm.start_project(entry, 1)
    for n, chunk in enumerate(chunks[:-1], 1):
        cm.record_part(entry, n, [chunk], "2026-11-15")
    assert cm.project_manifest(entry)["files"] == {}
    cm.record_part(entry, len(chunks), chunks[-1:], "2026-11-15")
    assert cm.project_manifest(entry)["files"]["demo/app.py"]["sha256"] == cm.file_digest(text)
    cm.record_part(entry, 1, split_sources([("demo/app.py", text.replace("первая", "другая"))], 50)[:1], "2026-11-15")
    assert cm.project_manifest(entry)["files"] == {}


def _environment(tmp_path, monkeypatch, files):
    monkeypatch.setattr(cr.crm, "collect_files", lambda _: list(files))
    monkeypatch.setattr(cr.crm, "effective_system_prompt", lambda *args: "sys")
    for name in ("SEEN_PATH", "RUN_PATH", "LOG_PATH", "CURSOR_PATH"):
        monkeypatch.setattr(cr, name, tmp_path / (name + ".json"))
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    monkeypatch.setattr(cr, "DATE", "2026-11-15")
    monkeypatch.setattr(cr.time, "time", lambda: 1_794_699_000.0)
    monkeypatch.setattr(cr.time, "sleep", lambda _: None)
    state = cr.runstate.new_run("default", "2026-11-15", ["demo"], now=1_794_699_000.0)
    return state


def _answer(partial=False):
    return {"elapsed_s": 1.0, "usage": {}, "raw_content": '{"findings": []}',
            "findings": [], "partial": partial, "finish_reason": "stop"}


def test_partial_answer_is_durable_but_not_complete_and_resume_reduces_size(tmp_path, monkeypatch):
    files = [("demo/a.py", "a\n" * 80), ("demo/b.py", "b\n" * 80)]
    state = _environment(tmp_path, monkeypatch, files)
    monkeypatch.setattr(cr, "MAX_CHARS", 200)
    monkeypatch.setattr(cr, "THRESHOLD", 200)
    monkeypatch.setattr(cr, "review_part", lambda label, pf, system: _answer(partial="part 1/2" in label))
    result = cr.review_project("demo", tmp_path, {}, state)
    entry = state["projects"]["demo"]
    assert result["error"].startswith("UnansweredPart:")
    assert entry["done_parts"] == [2]
    assert entry["unanswered"] == {"1": "partial"}
    assert json.loads(next(tmp_path.glob("demo_2026-11-15_p1of2_*.json")).read_text())["partial"]
    manifest = cm.run_manifest(state, "2026-11-15", "default", "done", [])
    assert not manifest["complete"] and manifest["incomplete_projects"] == ["demo"]
    calls = []
    monkeypatch.setattr(cr, "review_part", lambda label, pf, system: calls.extend(pf) or _answer())
    state["repair"] = True
    assert "error" not in cr.review_project("demo", tmp_path, {}, state)
    assert all("demo/b.py" not in rel for rel, _ in calls)
    assert cm.project_manifest(state["projects"]["demo"])["files_total"] == 2


def test_repair_baseline_rejects_partial_raw_and_reuses_only_matching_versions(tmp_path, monkeypatch):
    files = [("demo/a.py", "a = 1"), ("demo/b.py", "b = 1")]
    state = _environment(tmp_path, monkeypatch, files)
    monkeypatch.setattr(cr, "review_part", lambda *args: _answer())
    cr.review_project("demo", tmp_path, {}, state)
    baseline = cr.repair_baseline(state)
    assert set(baseline["demo"]) == {"demo/a.py", "demo/b.py"}
    raw_path = tmp_path / baseline["demo"]["demo/a.py"]["raw_file"]
    raw = json.loads(raw_path.read_text())
    raw_path.write_text(json.dumps({**raw, "partial": True}))
    assert cr.repair_baseline(state)["demo"] == {}
    raw_path.write_text(json.dumps(raw))
    for replacement in ([], {**raw, "of": 2},
                        {**raw, "review_input": {**raw["review_input"], "plan": "other-plan"}},
                        {**raw, "review_input": {**raw["review_input"], "sha256": "different-input"}}):
        raw_path.write_text(json.dumps(replacement))
        assert cr.repair_baseline(state)["demo"] == {}
    raw_path.write_text(json.dumps(raw))
    files[:] = [("demo/a.py", "a = 2"), ("demo/b.py", "b = 1"), ("demo/new.swift", "let x = 1")]
    repair = cr.runstate.new_run("default", "2026-11-15", ["demo"], now=1_794_699_000.0)
    repair.update(repair=True, repair_baseline=baseline)
    calls = []
    monkeypatch.setattr(cr, "review_part", lambda label, pf, system: calls.extend(pf) or _answer())
    cr.review_project("demo", tmp_path, {}, repair)
    assert {rel for rel, _ in calls} == {"demo/a.py", "demo/new.swift"}
    assert len(cm.project_manifest(repair["projects"]["demo"])["files"]) == 3
    assert json.loads(raw_path.read_text()) == raw
    assert len(cr.repair_baseline(repair)["demo"]) == 3


def test_fully_carried_project_preserves_findings_and_coverage(tmp_path, monkeypatch):
    files = [("demo/app.py", "x = 1")]
    state = _environment(tmp_path, monkeypatch, files)
    monkeypatch.setattr(cr, "review_part", lambda *args: _answer())
    cr.review_project("demo", tmp_path, {}, state)
    baseline = cr.repair_baseline(state)
    repair = cr.runstate.new_run("default", "2026-11-15", ["demo"], now=1_794_699_000.0)
    repair.update(repair=True, repair_baseline=baseline)
    monkeypatch.setattr(cr, "cleanup_findings_md", lambda path: pytest.fail("no review parts"))
    assert cr.review_project("demo", tmp_path, {}, repair)["parts"] == 0
    assert cm.project_manifest(repair["projects"]["demo"])["files"] == baseline["demo"]


def test_resume_at_interrupted_part_retains_proof_when_another_part_changed(tmp_path, monkeypatch):
    files = [(f"{char}.py", char * 140) for char in "abc"]
    state = _environment(tmp_path, monkeypatch, files)
    monkeypatch.setattr(cr, "MAX_CHARS", 200)
    monkeypatch.setattr(cr, "THRESHOLD", 200)
    monkeypatch.setattr(cr, "review_part", lambda *args: _answer())
    cr.review_project("demo", tmp_path, {}, state)
    entry = state["projects"]["demo"]
    old_proof = entry["coverage"]["parts"]["2"]["raw_file"]
    entry["coverage"]["parts"].pop("3")
    entry["done_parts"] = [1, 2]
    files[0] = ("a.py", "z" * 140)
    entry.update(sig=cr.runstate.partition_sig(files, 200), resume_from_part=3)

    calls = []

    def answer(label, part, system):
        calls.append(label)
        return _answer()

    monkeypatch.setattr(cr, "review_part", answer)
    cr.review_project("demo", tmp_path, {}, state)
    assert calls == ["project `demo` part 3/3", "project `demo` part 1/3"]
    assert entry["done_parts"] == [1, 2, 3]
    assert entry["coverage"]["parts"]["2"]["raw_file"] == old_proof


def test_main_keeps_unanswered_project_in_resume_queue(tmp_path, monkeypatch):
    state = _environment(tmp_path, monkeypatch, [("demo/a.py", "x")])
    state.update(status="paused", paused_until_ts=0)
    cr.runstate.save_run(cr.RUN_PATH, state)
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"projects": {"demo": {"path": str(tmp_path)}}}))
    monkeypatch.setattr(cr, "REGISTRY", registry)
    monkeypatch.setattr(cr, "provider_retry_delay", lambda: None)
    monkeypatch.setattr(cr, "boot_ts", lambda: None)
    monkeypatch.setattr(cr, "review_project", lambda *args: {"error": "UnansweredPart: 1/1 partial"})
    assert cr.main(["--resume"]) == 0
    saved = cr.runstate.load_run(cr.RUN_PATH)
    assert saved["status"] == "paused" and saved["completed"] == []
    assert saved["repair"] is True


def test_invalid_registry_is_reported_and_preserves_resume_state(tmp_path, monkeypatch, capsys):
    state = _environment(tmp_path, monkeypatch, [("demo/a.py", "x")])
    state.update(status="paused", paused_until_ts=0)
    cr.runstate.save_run(cr.RUN_PATH, state)
    saved = cr.RUN_PATH.read_bytes()
    registry = tmp_path / "registry.json"
    registry.write_text("[]", encoding="utf-8")
    notes = []
    monkeypatch.setattr(cr, "REGISTRY", registry)
    monkeypatch.setattr(cr, "boot_ts", lambda: None)
    monkeypatch.setattr(cr, "send_telegram_note", notes.append)

    assert cr.main(["--resume"]) == 1
    assert cr.RUN_PATH.read_bytes() == saved
    assert "registry.json" in capsys.readouterr().err and len(notes) == 1


@pytest.mark.parametrize("finish_reason", ["length", "content_filter", None])
def test_interrupted_json_is_still_incomplete(monkeypatch, finish_reason):
    monkeypatch.setattr(cr.crm, "call_gateway", lambda *args: {
        "response": {"choices": [{"message": {"content": '{"findings": []}'},
                                   "finish_reason": finish_reason}]}})
    assert cr.review_part("demo", [("demo/a.py", "x")], "sys")["partial"] is True


def test_repair_revalidates_baseline_of_projects_not_yet_visited(tmp_path, monkeypatch):
    state = _environment(tmp_path, monkeypatch, [("demo/a.py", "x")])
    review_input = cm.part_input("other-plan", 1, 1, [("other/b.py", "b")])
    raw = {"project": "other", "part": 1, "of": 1, "partial": False, "review_input": review_input,
           "finish_reason": "stop", "raw_content": '{"findings": []}'}
    (tmp_path / "other-proof.json").write_text(json.dumps(raw))
    state["repair_baseline"] = {"other": {"other/b.py": {
        "sha256": cm.file_digest("b"), "part": 1, "date": "2026-11-14",
        "raw_file": "other-proof.json", "review_input": review_input}}}
    assert "other/b.py" in cr.repair_baseline(state)["other"]
    (tmp_path / "other-proof.json").unlink()
    assert cr.repair_baseline(state)["other"] == {}


def test_different_pending_files_do_not_overwrite_carried_fragment_proofs(tmp_path, monkeypatch):
    files = [("demo/large.py", "a" * 90_000), ("demo/small.py", "b" * 20_000)]
    state = _environment(tmp_path, monkeypatch, files)
    state["repair"] = True
    monkeypatch.setattr(cr, "MAX_CHARS", 80_000)
    monkeypatch.setattr(cr, "THRESHOLD", 80_000)
    def answer(label, pf, system):
        response = _answer()
        response["raw_content"] = json.dumps({"summary": [rel for rel, _ in pf], "findings": []})
        return response

    monkeypatch.setattr(cr, "review_part", lambda label, pf, system: {
        **answer(label, pf, system), "partial": "part 1/2" in label})
    cr.review_project("demo", tmp_path, {}, state)
    baseline = cr.repair_baseline(state)
    assert set(baseline["demo"]) == {"demo/small.py"}
    proof = tmp_path / baseline["demo"]["demo/small.py"]["raw_file"]
    original = proof.read_bytes()
    repair = cr.runstate.new_run("default", "2026-11-15", ["demo"], now=1_794_699_000.0)
    repair.update(repair=True, repair_baseline=baseline)
    monkeypatch.setattr(cr, "review_part", answer)
    cr.review_project("demo", tmp_path, {}, repair)
    assert state["projects"]["demo"]["sig"] == repair["projects"]["demo"]["sig"]
    assert state["projects"]["demo"]["n_parts"] == repair["projects"]["demo"]["n_parts"] == 2
    assert proof.read_bytes() == original
    assert len(cr.repair_baseline(repair)["demo"]) == 2


def test_finalize_returns_failure_for_incomplete_files_even_with_no_remaining_projects(tmp_path, monkeypatch):
    state = _environment(tmp_path, monkeypatch, [("demo/a.py", "x")])
    state["completed"] = ["demo"]
    entry = cr.runstate.project_entry(state, "demo", "sig", 1)
    cm.start_project(entry, 1)
    monkeypatch.setattr(cr, "TELEGRAM_ENABLED", False)
    assert cr.finalize(state, "done") == 1


def test_redacted_diagnostic_json_does_not_erase_a_complete_response_proof(tmp_path, monkeypatch):
    state = _environment(tmp_path, monkeypatch, [("demo/a.py", "x = 1")])
    finding = {"file": "demo/a.py", "severity": "P2", "category": "bug",
               "description": "environment lookup can fail", "suggestion": "handle missing configuration",
               "evidence": 'key = os.environ["EXAMPLE_GATEWAY_KEY"]'}
    wire = json.dumps({"findings": [finding]})
    assert not cr.crm.parse_findings(wire).get("_partial")
    monkeypatch.setattr(cr, "review_part", lambda *args: {
        **_answer(), "raw_content": wire, "findings": [finding]})
    cr.review_project("demo", tmp_path, {}, state)
    raw_path = next(tmp_path.glob("demo_2026-11-15_p1of1_*.json"))
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    reparsed = cr.crm.parse_findings(raw["raw_content"])
    assert reparsed["findings"] == json.loads(wire)["findings"]  # executable lookup preserved
    assert raw["partial"] is False and len(raw["parsed"]["findings"]) == 1
    assert "demo/a.py" in cr.repair_baseline(state)["demo"]
    raw["partial"] = True
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    assert cr.repair_baseline(state)["demo"] == {}


@pytest.mark.parametrize("content", ["{}", '{"findings": null}', '{"findings": [42]}', '{"findings": [{}]}'])
def test_review_part_rejects_missing_findings_array(monkeypatch, content):
    monkeypatch.setattr(cr.crm, "call_gateway", lambda *args: {
        "response": {"choices": [{"message": {"content": content}, "finish_reason": "stop"}]}})
    result = cr.review_part("demo", [("demo/a.py", "x")], "sys")
    assert result.get("unanswered") and "error" in result


def test_mixed_answer_keeps_valid_findings_but_proves_no_coverage(monkeypatch):
    valid = {"file": "demo/a.py", "description": "one bad result", "suggestion": "validate output"}
    content = json.dumps({"findings": [valid, {"file": "demo/b.py", "description": []}]})
    monkeypatch.setattr(cr.crm, "call_gateway", lambda *args: {
        "response": {"choices": [{"message": {"content": content}, "finish_reason": "stop"}]}})
    result = cr.review_part("demo", [("demo/a.py", "x")], "sys")
    assert result["partial"] and result["findings"] == [dict(valid, verification="unverified", reason="missing_evidence")]


@pytest.mark.parametrize("names", [
    ["../escape"], ["drive:stream"], ["/absolute"], [".."], ["line\nbreak"],
    ["one/two", "ONE_two"]])
def test_registry_rejects_unsafe_or_colliding_artifact_names(tmp_path, monkeypatch, names):
    registry = tmp_path / "projects.json"
    registry.write_text(json.dumps({"projects": {name: {"path": "."} for name in names}}),
                        encoding="utf-8")
    monkeypatch.setattr(cr, "REGISTRY", registry)
    monkeypatch.setattr(cr, "send_telegram_note", lambda _: None)
    assert cr.load_review_projects() is None


def test_batch_saves_external_artifacts_and_repairs_only_changed_files(tmp_path, monkeypatch):
    files = [("sample/a.py", "x = 1"), ("sample/b.py", "y = 2")]
    _environment(tmp_path, monkeypatch, files)
    target = tmp_path / "sample"
    target.mkdir()
    registry = tmp_path / "projects.json"
    registry.write_text(json.dumps({"projects": {"sample": {"path": str(target)}}}),
                        encoding="utf-8")
    monkeypatch.setattr(cr, "REGISTRY", registry)
    monkeypatch.setattr(cr, "budget_gate", lambda: None)
    monkeypatch.setattr(cr, "BIWEEKLY", False)
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path / "logs" / "raw")
    calls = []

    def review(label, part, system):
        calls.extend(part)
        finding = {"file": part[0][0], "description": "missing check", "suggestion": "check input"}
        return {**_answer(), "findings": [finding], "raw_content": json.dumps({"findings": [finding]})}

    monkeypatch.setattr(cr, "review_part", review)
    assert cr.main([]) == 0
    assert calls == files
    assert list(target.iterdir()) == []
    assert json.loads(cr.LOG_PATH.read_text(encoding="utf-8"))["coverage"]["complete"]
    proof = next(cr.RAW_DIR.glob("*.json"))
    data = json.loads(proof.read_text(encoding="utf-8"))
    assert data["parsed"]["findings"][0]["description"] == "missing check"
    assert data["project_root_hash"] == cr.project_root_hash(target)
    calls.clear()
    files[1] = ("sample/b.py", "y = 3")
    assert cr.main(["--repair"]) == 0
    assert calls == files[1:]
    assert list(target.iterdir()) == []
