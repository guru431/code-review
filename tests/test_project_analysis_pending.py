"""Offline analysis tests for interrupted, incomplete and standalone runs."""
import json
import sys

import pytest

from importlib import import_module
from panalysis import engine

pa = import_module("project-analysis")


def _finding():
    return {"dimension": "logic", "severity": "P2", "file": "demo/app.py", "lines": "1",
            "description": "инвариант нарушен на рабочем пути", "suggestion": "починить"}


def _setup(tmp_path, monkeypatch):
    proj = tmp_path / "demo"
    proj.mkdir()
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"projects": {"demo": {"path": str(proj)}}}), encoding="utf-8")
    monkeypatch.setattr(pa, "INTEGRATED", True)
    monkeypatch.setattr(pa, "REGISTRY", reg)
    monkeypatch.setattr(pa, "SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(pa, "RUN_DIR", tmp_path / "state")
    monkeypatch.setattr(pa, "WIKI_PROJECTS", tmp_path / "wiki")
    monkeypatch.setattr(pa, "DATE", "2026-01-15")
    monkeypatch.setattr(pa.crm, "collect_files", lambda path: [("demo/app.py", "print(1)\n")])
    monkeypatch.setattr(pa, "load_intent_context", lambda *a, **k: "")
    calls = {"analyze": 0}

    def fake_analyze(*a, **k):
        calls["analyze"] += 1
        return {"summary": "", "findings": [_finding()]}

    monkeypatch.setattr(pa, "analyze_glm", fake_analyze)
    return proj, calls


def _verifier(monkeypatch, content):
    keys = []

    def call(spec, system, user, key_name=None):
        keys.append(key_name)
        if content is None:
            raise pa.crm.RateLimited(429, 60.0, {})
        return {"elapsed_s": 0.1,
                "response": {"choices": [{"message": {"content": content},
                                           "finish_reason": "stop"}]}}

    monkeypatch.setattr(pa.crm, "call_gateway", call)
    return keys


def _seen(tmp_path):
    return json.loads((tmp_path / "seen.json").read_text(encoding="utf-8"))


def test_quota_exhausted_leaves_finding_pending(tmp_path, monkeypatch):
    proj, _ = _setup(tmp_path, monkeypatch)
    _verifier(monkeypatch, None)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])

    assert pa.main() == 2
    assert _seen(tmp_path) == {}
    assert not (proj / "FINDINGS.md").exists()
    state = json.loads(pa._run_path("demo").read_text(encoding="utf-8"))
    assert state["done_parts"] == [1] and state["findings"]


def test_resume_verifies_pending_without_re_analyzing(tmp_path, monkeypatch):
    proj, calls = _setup(tmp_path, monkeypatch)
    _verifier(monkeypatch, None)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])
    assert pa.main() == 2
    assert calls["analyze"] == 1

    _verifier(monkeypatch, '{"real": true, "reason": "воспроизводится"}')
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo", "--resume"])

    assert pa.main() == 0
    assert calls["analyze"] == 1
    assert "инвариант нарушен" in (proj / "FINDINGS.md").read_text(encoding="utf-8")
    assert len(_seen(tmp_path)) == 1
    assert not pa._run_path("demo").exists()


def test_rejected_finding_still_registered_and_not_written(tmp_path, monkeypatch):
    proj, _ = _setup(tmp_path, monkeypatch)
    keys = _verifier(monkeypatch, '{"real": false, "reason": "теоретическая"}')
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])

    assert pa.main() == 0
    assert len(_seen(tmp_path)) == 1
    assert not (proj / "FINDINGS.md").exists()
    assert not pa._run_path("demo").exists()

    assert keys == ["analysis"]


def test_invalid_critic_verdict_writes_finding_marked_unverified(tmp_path, monkeypatch):
    proj, _ = _setup(tmp_path, monkeypatch)
    _verifier(monkeypatch, '{"real": null}')
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])

    assert pa.main() == 0
    assert "[unverified]" in (proj / "FINDINGS.md").read_text(encoding="utf-8")
    assert len(_seen(tmp_path)) == 1


def test_artifact_project_keeps_findings_md_untouched(tmp_path, monkeypatch, capsys):
    proj, _ = _setup(tmp_path, monkeypatch)
    reg = json.loads(pa.REGISTRY.read_text(encoding="utf-8"))
    reg["projects"]["demo"]["review_output"] = "artifact"
    pa.REGISTRY.write_text(json.dumps(reg), encoding="utf-8")
    closed = "# Findings — demo\n\n## 2026-01-01 · закрытое [P2]\n**Status:** done\n\n"
    (proj / "FINDINGS.md").write_text(closed, encoding="utf-8")
    _verifier(monkeypatch, '{"real": true, "reason": "воспроизводится"}')
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])

    assert pa.main() == 0
    assert (proj / "FINDINGS.md").read_text(encoding="utf-8") == closed
    assert "инвариант нарушен" in capsys.readouterr().err
    assert len(_seen(tmp_path)) == 1


def test_gateway_refusal_saves_progress_instead_of_traceback(tmp_path, monkeypatch):
    import urllib.error
    _setup(tmp_path, monkeypatch)

    def refuse(*a, **k):
        raise urllib.error.HTTPError("u", 400, "too large", {}, None)

    monkeypatch.setattr(pa, "analyze_glm", refuse)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])

    assert pa.main() == 1
    state = json.loads(pa._run_path("demo").read_text(encoding="utf-8"))
    assert state["done_parts"] == []


def test_network_failure_on_retry_after_rate_limit_saves_progress(tmp_path, monkeypatch):
    import urllib.error
    _setup(tmp_path, monkeypatch)
    answers = [pa.crm.RateLimited(429, 10.0, {}), urllib.error.URLError("шлюз моргнул")]

    def flaky(*a, **k):
        raise answers.pop(0)

    monkeypatch.setattr(pa, "analyze_glm", flaky)
    monkeypatch.setattr(pa.time, "sleep", lambda s: None)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo"])

    assert pa.main() == 1
    assert answers == []
    state = json.loads(pa._run_path("demo").read_text(encoding="utf-8"))
    assert state["done_parts"] == []


@pytest.mark.parametrize("content,finish", [
    ("not JSON", "stop"),
    ('{"summary":"ok"}', "stop"),
    ('{"findings":"invalid"}', "stop"),
    ('{"findings":[42]}', "stop"),
    ('{"findings":[{"dimension":"logic","description":42}]}', "stop"),
    ('{"findings":[]}', "length"),
    ('{"findings":[]}', "content_filter"),
    ('{"findings":[' + json.dumps(_finding()) + ',{"file":"unfinished', "stop"),
])
def test_incomplete_analysis_keeps_part_retryable(tmp_path, monkeypatch, content, finish):
    proj, _ = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(pa, "analyze_glm", engine.analyze_glm)
    calls = []

    def response(*a, **k):
        calls.append(1)
        return {"response": {"choices": [{"message": {"content": content},
                                           "finish_reason": finish}]}}

    monkeypatch.setattr(pa.crm, "call_gateway", response)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo", "--no-verify"])

    assert pa.main() == 1
    state = json.loads(pa._run_path("demo").read_text(encoding="utf-8"))
    assert state["done_parts"] == []
    assert state["findings"] == []
    assert state["incomplete"]["part"] == 1
    assert state["incomplete"]["finish_reason"] == finish
    assert not (proj / "FINDINGS.md").exists()
    assert not (tmp_path / "seen.json").exists()
    assert calls == [1]


def test_valid_empty_analysis_completes_and_resume_retries_failed_part(tmp_path, monkeypatch):
    proj, _ = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(pa, "analyze_glm", engine.analyze_glm)
    answers = ["not JSON", '{"findings":[]}']

    def response(*a, **k):
        return {"response": {"choices": [{"message": {"content": answers.pop(0)},
                                           "finish_reason": "stop"}]}}

    monkeypatch.setattr(pa.crm, "call_gateway", response)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo", "--no-verify"])
    assert pa.main() == 1
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo", "--no-verify", "--resume"])
    assert pa.main() == 0
    assert answers == []
    assert not pa._run_path("demo").exists()
    assert not (proj / "FINDINGS.md").exists()


def test_incomplete_second_part_preserves_completed_work(tmp_path, monkeypatch):
    proj, _ = _setup(tmp_path, monkeypatch)
    files = [("demo/app.py", "print(1)"), ("demo/other.py", "print(2)")]
    monkeypatch.setattr(pa.crm, "collect_files", lambda path: files)
    monkeypatch.setattr(pa, "PARTITION_THRESHOLD", 0)
    monkeypatch.setattr(pa, "greedy_partition", lambda *a: [[files[0]], [files[1]]])
    monkeypatch.setattr(pa, "analyze_glm", engine.analyze_glm)
    answers = [json.dumps({"findings": [_finding()]}), "not JSON", '{"findings":[]}']

    def response(*a, **k):
        return {"response": {"choices": [{"message": {"content": answers.pop(0)},
                                           "finish_reason": "stop"}]}}

    monkeypatch.setattr(pa.crm, "call_gateway", response)
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo", "--no-verify"])
    assert pa.main() == 1
    state = json.loads(pa._run_path("demo").read_text(encoding="utf-8"))
    assert state["done_parts"] == [1]
    assert state["findings"] == [_finding()]
    assert state["incomplete"]["part"] == 2
    monkeypatch.setattr(sys, "argv", ["project-analysis.py", "demo", "--no-verify", "--resume"])
    assert pa.main() == 0
    assert answers == []
    assert "инвариант нарушен" in (proj / "FINDINGS.md").read_text(encoding="utf-8")


def _all_dimensions(*args, **kwargs):
    return {"findings": [
        _finding(),
        dict(_finding(), dimension="architecture", description="Separate the cache"),
        dict(_finding(), dimension="feature", description="Export CSV", pain="Manual exports"),
    ]}


def test_directory_analysis_defaults_to_json_without_journal_writes(tmp_path, monkeypatch, capsys):
    project, _ = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(pa, "INTEGRATED", False)
    monkeypatch.setattr(pa, "REGISTRY", tmp_path / "no-registry.json")
    monkeypatch.setattr(pa, "analyze_glm", _all_dimensions)
    keys = _verifier(monkeypatch, '{"real": true}')
    assert pa.main([str(project)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["complete"] is True
    assert [row["dimension"] for row in result["findings"]] == ["logic", "architecture", "feature"]
    assert keys == ["analysis"]
    assert list(project.iterdir()) == []
    assert not pa.SEEN_PATH.exists()
    assert not pa.WIKI_PROJECTS.exists()
    assert list(pa.RUN_DIR.iterdir()) == []


def test_directory_analysis_write_is_explicit_and_deduplicated(tmp_path, monkeypatch, capsys):
    project, _ = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(pa, "INTEGRATED", False)
    monkeypatch.setattr(pa, "analyze_glm", _all_dimensions)
    args = [str(project), "--no-verify", "--write"]
    assert pa.main(args) == 0
    assert "[unverified]" in (project / "FINDINGS.md").read_text(encoding="utf-8")
    assert "Export CSV" in (project / "IDEAS.md").read_text(encoding="utf-8")
    page = pa.WIKI_PROJECTS / f"{project.name}-{pa.project_root_hash(project)[:16]}" / f"architecture-audit-{pa.DATE}.md"
    assert "Separate the cache" in page.read_text(encoding="utf-8")
    assert len(json.loads(capsys.readouterr().out)["findings"]) == 3
    assert pa.main(args) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_invalid_target_stops_before_model_call(tmp_path, monkeypatch):
    _, calls = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(pa, "INTEGRATED", False)
    assert pa.main([str(tmp_path / "missing")]) == 1
    assert calls == {"analyze": 0}


def test_standalone_masks_checkpoint_before_writing(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    row = dict(_finding(), description="password=" + "sample" * 8)
    pa.save_run_state("demo", "123", [1], [row])
    saved = pa.load_run_state("demo", "123")
    assert "sample" * 8 not in saved["findings"][0]["description"]
    assert "sample" * 8 in row["description"]


def test_analysis_and_verification_send_masked_messages(tmp_path, monkeypatch, capsys):
    from io import BytesIO

    project = tmp_path / "example"
    project.mkdir()
    token = "placeholder" * 4
    (project / "README.md").write_text(f"Purpose: sample. password={token}", encoding="utf-8")
    files = [("app.py", f"password='{token}'")]
    monkeypatch.setattr(pa, "INTEGRATED", False)
    monkeypatch.setattr(pa, "RUN_DIR", tmp_path / "state")
    monkeypatch.setattr(pa.crm, "collect_files", lambda path: files)
    monkeypatch.setattr(pa.crm, "load_key", lambda name: "")
    monkeypatch.setattr(pa.crm, "GATEWAY_BASE_URL", "https://example.invalid/v1")
    calls = []
    row = dict(_finding(), file="app.py", description=f"password={token}", unused=token)

    def send(request, timeout):
        calls.append(json.loads(request.data)["messages"][-1]["content"])
        data = {"findings": [row]} if len(calls) == 1 else {"real": True}
        envelope = {"choices": [{"message": {"content": json.dumps(data)}, "finish_reason": "stop"}]}
        return BytesIO(json.dumps(envelope).encode())

    monkeypatch.setattr(pa.crm.urllib.request, "urlopen", send)
    assert pa.main([str(project)]) == 0
    assert len(calls) == 2
    assert "Purpose: sample" in calls[0] and "Source excerpt" in calls[1]
    assert all(token not in data for data in calls)
    result = json.loads(capsys.readouterr().out)
    assert "unused" not in result["findings"][0]
    assert token not in result["findings"][0]["description"]


def test_malformed_provider_response_retains_retryable_part(tmp_path, monkeypatch, capsys):
    _setup(tmp_path, monkeypatch)

    def invalid(*args, **kwargs):
        raise json.JSONDecodeError("malformed", "untrusted response", 0)

    monkeypatch.setattr(pa, "analyze_glm", invalid)
    assert pa.main(["demo"]) == 1
    assert "untrusted response" not in capsys.readouterr().err
    assert json.loads(pa._run_path("demo").read_text(encoding="utf-8"))["done_parts"] == []
