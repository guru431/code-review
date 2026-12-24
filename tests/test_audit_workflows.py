"""Behavior across multiple commands, using disposable state and an offline transport."""
import io
import json
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest

import coverage_manifest
import crutils
import local_reports
from panalysis import routing
import review
import review_batch as batch
import review_config as config
import review_core as core
import review_transport
import runstate
import terminal_ui
import workflow


@pytest.fixture
def offline(tmp_path, monkeypatch, capsys):
    root, home = tmp_path / "demo", tmp_path / "state"
    root.mkdir()
    home.mkdir()
    (root / "app.py").write_text("run(1)\nrun(2)\n", encoding="utf-8")
    (home / "projects.json").write_text(json.dumps({"projects": {
        "demo": {"path": "../demo", "review_output": "findings"}}}), encoding="utf-8")
    monkeypatch.setattr(core, "_git_tracked_paths", lambda path, result=None: None)
    monkeypatch.setattr(batch, "DATE", "2024-01-02")
    monkeypatch.setattr(batch.time, "time", lambda: 1704196800.0)
    monkeypatch.setattr(batch, "budget_gate", lambda: None)
    requests, replies = [], []

    def respond(request, timeout):
        requests.append(json.loads(request.data))
        if not replies:
            pytest.fail("No simulated request expected")
        response = replies.pop(0)
        if isinstance(response, Exception):
            raise response
        payload, finish = response if isinstance(response, tuple) else (response, "stop")
        message = payload if isinstance(payload, str) else json.dumps(payload)
        data = {"choices": [{"message": {"content": message}, "finish_reason": finish}]}
        return io.BytesIO(json.dumps(data).encode())

    monkeypatch.setattr(review_transport, "urlopen", respond)
    def run(*argv, rc=0, plain=False):
        capsys.readouterr()
        status = review.main(["--home", str(home), *map(str, argv)])
        output = capsys.readouterr()
        assert status == rc, (output.err, output.out)
        return output.out if plain or not output.out else json.loads(output.out)
    return SimpleNamespace(run=run, home=home, root=root, requests=requests, replies=replies)


def row(n=1, **fields):
    return dict(dict(file="app.py", severity="P2", lines=str(n), evidence=f"run({n})",
                     description=f"issue {n}", category="bug", suggestion="check input"), **fields)


def test_review_resume_advances_verification_and_filters_rejections(offline):
    env = offline
    args = ["review", env.root, "--verify-model", "checker"]
    env.replies.extend([dict(findings=[row(severity="p0"), row(2)]),
                        dict(real=False, reason="unreachable"), dict(real=True, reason="reachable")])
    result = env.run(*args, "--max-requests", "2", rc=2)
    assert result["pending_checks"] == [2] and result["parsed"]["_partial"]
    assert result["parsed"]["findings"] == [row(2)]
    resume = args + ["--resume", result["record_id"], "--max-requests", "1"]
    preview = env.run(*resume, "--dry-run")
    assert preview["initial_requests"] == 0 and preview["reused_parts"] == [1]
    result = env.run(*resume, "--confirm", preview["preview_id"], "--fail-on", "P1")
    assert result["complete"] and len(result["checks"]) == 2 and len(env.requests) == 3
    assert env.requests[-1]["model"] == "checker"
    assert len(env.run("judge", result["record_id"])) == 2
    assert env.run("status", result["record_id"])["invocation"]["verify_model"] == "checker"
    assert len(env.run("history", "--limit", 1)) == 1
    assert "Started" in env.run("history", "--format", "text", plain=True)
    (env.root / "app.py").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="resume"):
        env.run(*resume, "--dry-run")


def test_review_policies_and_saved_evidence(offline):
    env = offline
    env.replies.append(dict(findings=[row(evidence="missing", severity="critical"), row(2)]))
    sarif = env.run("review", env.root, "--fail-on", "P1", "--format", "sarif")
    assert sarif["version"] == "2.1.0"
    report = sarif["runs"][0]
    assert report["properties"]["complete"] and len(report["results"]) == 1
    assert report["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    reparsed = env.run("reparse", report["properties"]["id"])
    assert reparsed["findings"][0]["verification"] == "unverified"
    (env.root / "app.py").unlink()
    (env.root / "auth.json").write_text("{}", encoding="utf-8")
    assert env.run("analyze", env.root, "--incomplete", "fail")["excluded"]["private"] == 1
    empty = env.run("review", env.root, "--format", "ci", "--on-empty", "fail", rc=2)
    assert empty["status"] == "empty" and not empty["complete"]


def test_passes_dispute_unverified_quotes_and_normalize_spaces(offline):
    env = offline
    env.replies.extend([dict(findings=[row(evidence="run(1) "), row(2, evidence="unknown")]),
                        dict(findings=[row(), row(2, evidence="unknown")]),
                        dict(real=False, reason="unreachable"), dict(real=False, reason="unreachable")])
    result = env.run("review", env.root, "--passes", "data", "general", "--verify-model", "checker")
    assert len(result["parsed"]["comparison"]) == 3 and len(result["checks"]) == 2
    assert all(c["finding"]["evidence"] == "unknown" for c in result["checks"])


def test_private_preview_and_configuration_do_not_cross_invocations(offline, tmp_path):
    env = offline
    (env.home / "redact-patterns.txt").write_text("literal:run(1)\nregex:run\\(2\\)\n", encoding="utf-8")
    (env.root / "FINDINGS-archive.md").write_text(
        "## Previous\n**Status:** done (wontfix)\n**Resolved:** prior decision\n"
        + chr(96)*3 + "\n## Fake entry\n**Status:** wontfix\n" + chr(96)*3 + "\n", encoding="utf-8")
    args = ["review", env.root, "--show-request"]
    data = env.run(*args)
    assert data["redactions"] == {"app.py": 2} and "prior decision" not in str(data["requests"])
    system, user = env.run(*args, "--archives")["requests"][0]["messages"]
    assert "Previous" not in system["content"] and "prior decision" in user["content"]
    assert "run(1)" not in user["content"] and "Fake entry" not in user["content"]
    with pytest.raises(ValueError, match="blocked"):
        env.run("review", env.root, "--fail-on-secret")
    with pytest.raises(ValueError, match="preview ID"):
        env.run("review", env.root, "--confirm", "")
    other = tmp_path / "other"
    assert "run(1)" in str(env.run("--home", other, *args)["requests"])
    assert not other.exists() and not env.requests
    (env.home / "projects.json").write_text(json.dumps({"projects": {
        "demo": {"path": "../demo", "review_output": "artifact"}}}), encoding="utf-8")
    assert env.run("analyze", "demo", "--dry-run")["preview_id"] != env.run(
        "analyze", "demo", "--dry-run", "--write")["preview_id"]


def test_analysis_evidence_and_resumed_parts(offline):
    env = offline
    (env.root / "other.py").write_text("run(3)\n", encoding="utf-8")
    (env.root / "spec.md").write_text("Keep all items", encoding="utf-8")
    args = ["analyze", "demo", "--document", "spec.md", "--part-size", 15]
    requirement = dict(document="spec.md", file="app.py", quote="all items", conclusion="matches")
    valid = dict(row(), dimension="logic")
    env.replies.extend([dict(findings=[], requirements=[requirement]), (dict(findings=[valid]), "length")])
    first = env.run(*args, "--no-verify", "--incomplete", "allow")
    assert first["diagnostic"]["recovered"][0]["description"] == valid["description"]
    (env.root / "other.py").write_text("run(4)\n", encoding="utf-8")
    (env.root / "FINDINGS.md").write_text("## new\n", encoding="utf-8")
    preview = env.run(*args, "--resume", "--dry-run")
    assert preview["initial_requests"] == 1
    env.replies.append(dict(findings=[]))
    second = env.run(*args, "--resume")
    assert second["requirements"][0]["conclusion"] == "matches" and len(env.requests) == 3


def test_two_phase_apply_midnight_and_delivery(offline, tmp_path, monkeypatch):
    env = offline
    other = tmp_path / "second"
    other.mkdir()
    (other / "app.py").write_text("run(1)", encoding="utf-8")
    registry = {name: {"path": "../" + name, "review_output": "findings"} for name in ("demo", "second")}
    (env.home / "projects.json").write_text(json.dumps(dict(projects=registry)), encoding="utf-8")
    env.replies.extend([dict(findings=[row()]), dict(findings=[row()])])
    first = env.run("batch", "--plan", "--format", "json")
    assert first["complete"] and not (env.home / ".code-review-seen.json").exists()
    second = env.run("batch", "--plan", "--repair", "--format", "json")
    assert second["requests"] == 0 and len(second["findings"]) == 2
    args = ["apply", second["record_id"]]
    monkeypatch.setattr(batch, "DATE", "2033-12-31")
    with pytest.raises(ValueError, match="Unknown project"):
        env.run(*args, "--select", "typo")
    path = other / "FINDINGS.md"
    path.write_text("# Changed", encoding="utf-8")
    with pytest.raises(ValueError, match="Plan changed"):
        env.run(*args)
    assert not (env.root / "FINDINGS.md").exists()
    path.unlink()
    real = local_reports.apply_project
    def flaky(root, name, plans):
        if name == "second":
            raise OSError("transient failure")
        return real(root, name, plans)
    monkeypatch.setattr(local_reports, "apply_project", flaky)
    with pytest.raises(OSError):
        env.run(*args)
    monkeypatch.setattr(local_reports, "apply_project", real)
    assert env.run(*args)["applied"] == ["FINDINGS.md"]
    assert path.read_text(encoding="utf-8").count("## ") == 1
    assert len(json.loads((env.home / ".code-review-seen.json").read_text(encoding="utf-8"))) == 2


def test_mixed_decisions_and_invalid_history(offline):
    env = offline
    env.replies.extend([dict(findings=[dict(row(), dimension="logic"),
                                      dict(row(2), dimension="optimization")]), dict(real=True, reason="ok")])
    report = env.run("analyze", "demo", "--plan")
    assert len(env.run("judge", report["record_id"])) == 2
    (env.home / "runs" / ("0"*32 + ".json")).write_text("{", encoding="utf-8")
    (env.home / ".code-review-run.json").write_text("[]", encoding="utf-8")
    assert env.run("status")["invalid_checkpoints"] == [".code-review-run.json"]
    assert len(env.run("history")) == 1
    env.run("apply", report["record_id"])
    assert len(json.loads((env.home / ".project-analysis-seen.json").read_text(encoding="utf-8"))) == 2


def test_duration_and_invalid_checkpoint_contracts(tmp_path):
    state = runstate.new_run("test", "2025-01-01", ["demo"], 1717232400.0)
    runstate.project_entry(state, "demo", "hash", 1)
    runstate.mark_part_done(state, "demo", 1, {"elapsed_s": -1}, now=1717232399.0)
    assert state["projects"]["demo"]["stats"]["elapsed_s"] == 0
    file = tmp_path / "state.json"
    for extra in ({"schema": 99}, {"errors": {"demo": {}}}, {"windows": -1}, {"parts_started": True}):
        runstate.save_run(file, state | extra)
        with pytest.raises(ValueError, match="checkpoint"):
            runstate.load_run(file)
    cov = {"coverage": {"parts": {"1": {"date": "2025", "files": {
        "a.py [review slice 0:0/0 sha=0123456789ab line=1]": "123"}}}}}
    assert not coverage_manifest.project_manifest(cov)["files"]


def test_queue_owner_and_immediate_local_resume(offline):
    env = offline
    state = runstate.new_run(batch.PROVIDER, "2024-01-02", ["demo"], 1704196800.0)
    state["hostname"] = socket.gethostname()
    path = env.home / ".code-review-run.json"
    runstate.save_run(path, state)
    args = ["batch", "--resume", "--max-requests", 1, "--format", "json"]
    with config._state_rmw_lock(path):
        assert env.run(*args)["reason"] == "active run"
    env.replies.append(dict(findings=[]))
    assert env.run(*args)["complete"]


def test_preserve_journals_and_sanitize_entries(tmp_path):
    raw = "# Findings — demo\r\n\r\n## Old\r\n**Status:** open\r\n"
    path = tmp_path / "FINDINGS.md"
    path.write_bytes(raw.encode())
    batch.append_findings_md(tmp_path, "demo", [row()])
    routing.append_analysis_findings_md(tmp_path, "demo", [dict(row(2), dimension="logic")], "2025-03-05")
    assert b"\n" not in path.read_bytes().replace(b"\r\n", b"")
    marker = "demo" * 4
    crutils.upsert_finding(path, "demo", "safe\n## fake", "P2", "password=" + marker, "what",
                           "try\n**Status:** done", today="2025-03-05")
    assert marker not in path.read_text(encoding="utf-8")
    assert len(crutils.split_findings_blocks(path.read_text(encoding="utf-8"))[1]) == 4
    text = "## A\n" + chr(96)*3 + "inline" + chr(96)*3 + "\n<!-- x:begin -->body<!-- x:end -->\n## B\n"
    assert len(crutils.split_findings_blocks(text)[1]) == 2


def test_legacy_feature_decisions_and_dispositions(tmp_path):
    (tmp_path / "IDEAS-archive.md").write_text("## 2024-12-01 · old request [P2]\n", encoding="utf-8")
    routing.append_ideas_md(tmp_path, "demo", [dict(row(), description="old request")], "2025-03-05")
    assert not (tmp_path / "IDEAS.md").exists()
    path = tmp_path / "FINDINGS.md"
    name = "C:/demo/test.py"
    path.write_text(f"## Old\n**Context:** file {chr(96)}{name}:1{chr(96)} category=bug\n"
                    "**What:** issue 1\n**Status:** wontfix\n", encoding="utf-8")
    assert crutils.finding_hash(row(file=name)) in crutils.existing_finding_hashes(path)


def test_source_and_copy_fail_safely(monkeypatch, tmp_path):
    def missing(*args, **kwargs):
        raise subprocess.TimeoutExpired("clip", 5)
    monkeypatch.setattr(terminal_ui.subprocess, "run", missing)
    assert "a.py" in terminal_ui.copy_path("a.py")
    assert terminal_ui.source(dict(row(), project="gone"), {"projects": {}}) == "Unavailable source"
    path = tmp_path / "a.cpp"
    path.write_text("run()", encoding="utf-8")
    run = dict(invocation={"cpp": True}, projects={"p": dict(root=str(tmp_path), versions={
        "a.cpp": workflow.digest("run()")})})
    assert "run()" in terminal_ui.source(row(file="a.cpp"), run)


def test_parallel_python_calls_keep_independent_homes_and_rules(offline, tmp_path, monkeypatch):
    a = offline.home
    b = tmp_path / "other"
    b.mkdir()
    (a / "redact-patterns.txt").write_text("run(1)", encoding="utf-8")
    (b / "redact-patterns.txt").write_text("run(2)", encoding="utf-8")
    rendezvous = Barrier(2, timeout=5)

    def collect(path, result=None):
        rendezvous.wait()
        return None

    monkeypatch.setattr(core, "_git_tracked_paths", collect)
    def preview(home):
        args = review.parse_args(["--home", str(home), "review", str(offline.root), "--show-request"])
        outcome = review.run(args, review.RuntimeConfig.from_env(args))
        return outcome.result["requests"][0]["messages"][-1]["content"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(preview, [a, b])
    assert "run(1)" not in first and "run(2)" in first
    assert "run(1)" in second and "run(2)" not in second


def test_bad_root_and_declined_item_do_not_enter_a_plan(offline, monkeypatch):
    root = offline.root
    archive = root / "FINDINGS-archive.md"
    archive.write_text("## Declined\n**Context:** file app.py:1 category=bug\n"
                       "**What:** issue 1\n**Status:** deferred\n", encoding="utf-8")
    offline.replies.extend([dict(findings=[dict(row(), dimension="logic")]), dict(real=True, reason="yes")])
    result = offline.run("analyze", "demo", "--plan")
    assert not any(p["diff"] for p in result["plan"])
    monkeypatch.setattr(type(root), "is_junction", lambda p: p == root, raising=False)
    with pytest.raises(ValueError, match="linked project"):
        offline.run("apply", result["record_id"])
    assert not (root / "FINDINGS.md").exists()


def test_unanswered_batch_respects_retry_and_request_limits(offline, monkeypatch):
    def unexpected(seconds):
        pytest.fail(f"unexpected wait {seconds}")
    monkeypatch.setattr(batch.time, "sleep", unexpected)
    (offline.root / "app.py").write_text("x" * 8000, encoding="utf-8")
    args = ["batch", "--format", "json", "--part-size", 10000, "--max-requests", 1]
    offline.replies.append("bad reply")
    first = offline.run(*args, "--incomplete", "fail", rc=2)
    assert not first["complete"]
    path = offline.home / ".code-review-run.json"
    state = runstate.load_run(path)
    assert state["projects"]["demo"]["retry_max_chars"] == 4000
    assert list((offline.home / "logs/code-review-cron_raw").glob("*.unanswered.json"))
    state.update(infra_pauses=batch.INFRA_RETRY_WINDOWS, paused_until_ts=0)
    runstate.save_run(path, state)
    preview = offline.run(*args, "--resume", "--dry-run")
    assert preview["parts"] > 1
    offline.replies.append("bad reply")
    offline.run(*args, "--resume", "--incomplete", "allow")
    assert runstate.load_run(path)["status"] != "paused"


def test_empty_batch_resume_and_bad_cli_args(offline, capsys):
    text = offline.run("batch", "--resume", "--dry-run", "--format", "text", plain=True)
    assert "no matching run" in text and "review ." not in text
    assert not (offline.home / "runs").exists()
    with pytest.raises(SystemExit) as exc:
        review.parse_args(["--lang=ru", "batch", "--wait-for-pause"])
    assert exc.value.code == 2 and "--resume" in capsys.readouterr().err
    assert review.parse_args(["analyze", "--dry-run", "--", "-dir"]).target == "-dir"
    assert review.parse_args(["analyze", "--explain-selection", "demo"]).target == "demo"
    assert review.parse_args(["review", "--explain-selection", str(offline.root)]).path == str(offline.root)


def test_no_false_suppression_or_status_injection():
    findings = [row(category="security", severity="P1", evidence="[REDACTED]",
                    description="writes the wrong account"),
                row(category="security", severity="P1", evidence="code", description="hypothetically breaks")]
    assert batch.suppress_false_positives(findings) == findings
    assert [f["severity"] for f in findings] == ["P1", "P3"]
    command = workflow.shell_command(["python", "review.py", "path $value & foo\nbar"])
    assert "\n" not in command and "'path $value & foobar'" in command


def test_markdown_boundaries_inside_a_generated_block():
    text = ("## Old\n**What:** text\n<!-- item:begin -->\ninner\n<!-- item:end -->\n"
            "**Status:** done\n## New\n**Status:** open\n")
    entries = crutils.split_findings_blocks(text)[1]
    assert len(entries) == 2 and crutils._closed_disposition(entries[0]) == "delete"
    assert len(crutils.split_findings_blocks("## A\n<!-- x:begin -->\n## B\n## C\n")[1]) == 3
