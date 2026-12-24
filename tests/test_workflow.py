"""End-to-end offline CLI exercises and transactional state invariants."""
from datetime import datetime
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import crutils
from patterns import extract, store, autopromote as ap, catalog_build, refresh
from panalysis import engine, routing
import review_config as config

multi = importlib.import_module("code-review-multi")
batch = importlib.import_module("code-review-cron")
CLI = Path(__file__).resolve().parents[1] / "review.py"


def test_journal_syntax_and_exact_rewrite(tmp_path):
    p = tmp_path / "FINDINGS.md"
    preamble = "\ufeff# Findings — other\nCustom instructions\n\n"
    protected = ("<!-- lint:begin -->\nGenerated\n## x\n**Status:** open\n<!-- lint:end -->\n"
                 "## report\n**Status:** open (not deferred)\n~~~~lang\n```\n**Status:** done\n~~~~\n")
    closed = "## 2026-03-05 · Old [P2]\n**Status:** done\n\n"
    for action in (lambda: crutils.cleanup_findings_md(tmp_path),
                   lambda: crutils.remove_findings(p, ["Old"])):
        p.write_text(preamble + closed + protected, encoding="utf-8")
        assert action()
        assert p.read_text(encoding="utf-8") == preamble + protected
    finding = {"file": "my app.py", "severity": "P1", "lines": 3,
               "description": "error\n## extra", "suggestion": "try again\n## other"}
    assert batch.append_findings_md(tmp_path, "demo", [finding])
    assert not batch.append_findings_md(tmp_path, "demo", [finding])
    text = p.read_text(encoding="utf-8")
    assert text.startswith(preamble) and "\n## extra" not in text and text.endswith(protected)
    assert text.count("\ufeff") == 1 and text.count("# Findings") == 1


def test_repeated_delivery_updates_verification_and_priority(tmp_path):
    row = dict(file="a.py", description="same", dimension="logic", severity="P3", verification="unverified")
    routing.append_analysis_findings_md(tmp_path, "project", [row], "2026-02-01")
    row.pop("verification")
    row["severity"] = "P1"
    routing.append_analysis_findings_md(tmp_path, "project", [row], "2026-02-01")
    result = (tmp_path / "FINDINGS.md").read_text(encoding="utf-8")
    assert result.count("## ") == 1 and "[P1]" in result and "[unverified]" not in result


def test_registry_and_exclusions(tmp_path, monkeypatch):
    reg = tmp_path / "reg.json"
    monkeypatch.setattr(multi, "REGISTRY", reg)
    for data in ['{"projects":{"a":{},"a":{"path":"."}}}',
                 '{"projects":{"a":{"path":".","analysis_sunset":"false"}}}',
                 '{"projects":{"a":{"path":".","review_exclude":"src/"}}}']:
        reg.write_text(data, encoding="utf-8")
        with pytest.raises(ValueError):
            config.read_projects(reg)
    reg.write_text(json.dumps({"projects":{"a":{"path":".","review_exclude":["a.py", "*.md"]}}}), encoding="utf-8")
    for f in ["a.py", "README.md", "FINDINGS-archive.md"]:
        (tmp_path / f).write_text("private", encoding="utf-8")
    from panalysis.context import load_intent_context
    assert not load_intent_context(tmp_path, "demo")
    assert not multi._passes_filter(tmp_path / "a.py", root=tmp_path)
    assert multi.partition(list(range(4)), "3/3") == [3]


def test_bounded_excerpts_and_verdict_reasons(monkeypatch):
    calls = []
    def answer(*args, **kwargs):
        calls.append(args[-1])
        return {"response": {"choices": [{"message": {"content": '{"real":false}'}, "finish_reason": "stop"}]}}
    monkeypatch.setattr(engine.crm, "call_gateway", answer)
    rows = [dict(file=f, lines="1-100000") for f in ("a.py", "tests/a.py")]
    verdicts = engine.verify_logic(rows, sources={"a.py": "ok\n"*100000})
    assert all(v["unverified"] for v in verdicts) and len(calls) == 1
    assert "100000: ok" in calls[0] and len(calls[0]) < 13000


def test_pattern_evidence_and_validation(tmp_path):
    assert extract.parse_line("9"*4301) is None
    assert ap.family("org/qwen-14b") == ap.family("org/qwen-7b")
    for n in (1, 5, 6):
        index = ap.Index(["atomic replacement timeout missing"] + ["another issue"]*(n-1))
        assert index.search(ap.tokens("atomic replacement timeout missing"), 4) == [0]
        assert not index.search({"timeout"}, 4)
    row = dict(project="a", file="x.py", line=3, description="one bug")
    two = [dict(row, model="a"), dict(row, model="b")]
    reply = '{"candidates":[{"title":"t","detect":"d","member_indices":[0,1]}]}'
    assert not refresh.synthesize("python", two, lambda *args: reply)
    assert not ap.parse_verdicts('{"verdicts":[{"id":"C1","real":true},{"id":"C1","real":true}]}')
    path = tmp_path / "CATALOG.md"
    catalog_build.initialize_catalog(path)
    catalog_build.build(path, tmp_path)
    out = tmp_path / "known-antipatterns.md"
    original = out.read_bytes()
    path.write_text(path.read_text(encoding="utf-8").replace("**Detect:", "**Typo:"), encoding="utf-8")
    with pytest.raises(ValueError):
        catalog_build.build(path, tmp_path)
    assert out.read_bytes() == original
    with pytest.raises(OSError):
        with store.transaction(tmp_path, [out]):
            out.write_text("changed", encoding="utf-8")
            raise OSError("interrupted")
    assert out.read_bytes() == original


def test_closed_child_cannot_contribute_under_open_parent(tmp_path, monkeypatch):
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"projects": {"parent": {"path": ".", "allow_patterns": True},
                                          "child": {"path": "child", "privacy": "private"}}}), encoding="utf-8")
    monkeypatch.setattr(extract, "PROJECT_REGISTRY", reg)
    log = tmp_path / "multi-review_2010-03-02.log"
    rows = [dict(file=f, description="issue", suggestion="fix") for f in (".github/a.yml", "child/b.yml")]
    log.write_text(json.dumps({"project_root_hash": crutils.project_root_hash(tmp_path),
                               "timestamp": "2026-11-01T22:00:00", "parsed": {"findings": rows}}), encoding="utf-8")
    collected = extract.collect(tmp_path, 1, now=datetime(2026, 11, 2, 20), for_mining=True)
    assert [r["file"] for r in collected] == [".github/a.yml"]


# Fresh process for each invocation, with a stub instead of a network connection.
RUN = """
import sys, json, io, urllib.request, runpy
sys.path.insert(0,sys.argv[1])
sys.argv=sys.argv[2:]
def fake(req, timeout):
    message=json.loads(req.data)["messages"][0]["content"]
    row=dict(file="a.py", lines="1", severity="P2", description="broken", suggestion="fix")
    if "boolean" in message:
        result=dict(real=True,reason="verified")
    elif "implementation against" in message:
        result=dict(findings=[dict(row,dimension="logic")], summary="test")
    else:
        result=dict(findings=[dict(row,category="bug",evidence="x = 1")])
    data=dict(choices=[dict(message=dict(content=json.dumps(result)),finish_reason="stop")])
    return io.BytesIO(json.dumps(data).encode())
import review_transport
review_transport.urlopen=fake
runpy.run_path(sys.argv[0],run_name="__main__")
"""


@pytest.fixture
def cli(tmp_path):
    project = tmp_path / "demo"
    project.mkdir()
    (project / "a.py").write_text("x = 1", encoding="utf-8")
    subprocess.run(["git", "-C", str(project), "init", "-q"], env=config.git_env(),
                   capture_output=True, check=True, timeout=10)
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"projects": {"demo": {"path": "demo", "review_output": "findings"}}}), encoding="utf-8")
    env = dict(os.environ, CODE_REVIEW_HOME=str(tmp_path / "private"), CODE_REVIEW_REGISTRY=str(reg))
    def run(*args, rc=0, plain=False):
        subprocess.run(["git", "-C", str(project), "add", "--all"], env=config.git_env(),
                       capture_output=True, check=True, timeout=10)
        result = subprocess.run([sys.executable, "-c", RUN, str(CLI.parent), str(CLI), *args],
                                capture_output=True, encoding="utf-8", cwd=project, timeout=15, env=env)
        assert result.returncode == rc, (result.stderr, result.stdout)
        return result.stdout if plain else json.loads(result.stdout)
    return run, project, env


@pytest.mark.integration
def test_confirmed_preview_and_history(cli):
    run, project, env = cli
    info = run("review", ".", "--save-preview")
    key = info["preview_id"]
    result = run("review", ".", "--confirm", key, "--format", "ci", "--fail-on", "P2", rc=3)
    assert result["complete"] and result["counts"]["P2"] == 1
    assert run("reparse", result["id"])["recovered"] == 1
    assert run("status", result["id"])["requests"] == 1
    assert run("history")[0]["id"] == result["id"]
    (project / "a.py").write_text("x = 2", encoding="utf-8")
    run("review", ".", "--confirm", key, rc=1, plain=True)
    (project / "a.py").write_text("x = 1", encoding="utf-8")
    env["CODE_REVIEW_BASE_URL"] = "https://example.invalid/v1"
    run("review", ".", "--confirm", key, rc=1, plain=True)
    assert len(run("history")) == 1


@pytest.mark.integration
@pytest.mark.parametrize("command", ["analyze", "batch"])
def test_preview_plan_and_apply(cli, command):
    run, project, env = cli
    options = [command] + (["demo"] if command == "analyze" else []) + ["--format", "json", "--plan"]
    plan = run(*options, "--show-request")
    assert not Path(env["CODE_REVIEW_HOME"]).exists()
    assert "x = 1" in plan["requests"][0]["messages"][1]["content"]
    result = run(*options, "--confirm", plan["preview_id"])
    path = project / "FINDINGS.md"
    assert result["complete"] and result["plan"] and not path.exists()
    assert "FINDINGS.md" in run("apply", result["record_id"])["applied"]
    assert path.read_text(encoding="utf-8").count("broken") == 2
    run("apply", result["record_id"], rc=1, plain=True)


@pytest.mark.integration
def test_analysis_resumes_only_pending_verdicts(cli):
    run, project, env = cli
    first = run("analyze", ".", "--max-requests", "1", rc=2)
    assert not first["complete"] and first["counts"]["pending"] == 1
    resumed = run("analyze", ".", "--resume", "--max-requests", "1")
    assert resumed["complete"] and resumed["checks"][0]["real"]


@pytest.mark.integration
def test_text_and_noninteractive_ui(cli):
    run, _, _ = cli
    assert "код 0" in run("--lang", "ru", "review", ".", "--format", "text", plain=True)
    assert "\x1b" not in run("ui", plain=True)


@pytest.mark.integration
def test_real_windows_junction_uses_physical_root_and_masks_context(cli):
    if os.name != "nt":
        pytest.skip("Windows junction")
    import _winapi
    run, project, env = cli
    nested = project / "generated"
    nested.mkdir()
    (nested / "b.py").write_text("private_fixture", encoding="utf-8")
    (project / "README.md").write_text("private_document", encoding="utf-8")
    alias = project.parent / "alias"
    _winapi.CreateJunction(str(project), str(alias))
    registry = {"projects": {"team/demo": {"path": "alias", "review_exclude": ["generated/", "*.md"]}}}
    Path(env["CODE_REVIEW_REGISTRY"]).write_text(json.dumps(registry), encoding="utf-8")
    for args in (["review", str(alias)], ["analyze", "team/demo"], ["analyze", str(project)], ["batch"]):
        body = run(*args, "--show-request")["requests"]
        wire = json.dumps(body)
        assert "x = 1" in wire and "private_fixture" not in wire and "private_document" not in wire


@pytest.mark.integration
def test_two_processes_coordinate_journal_across_state_directories(tmp_path):
    project = tmp_path / "demo"
    project.mkdir()
    code = """
import sys, time
from pathlib import Path
import crutils
base = Path(sys.argv[1])
original = crutils.atomic_write_text
def slow(path, text):
    if sys.argv[2] == "first":
        (base / "writing").touch()
        time.sleep(0.35)
    original(path, text)
crutils.atomic_write_text = slow
crutils.upsert_finding(base / "demo" / "FINDINGS.md", "demo", sys.argv[2], "P2",
                       "example", "issue", "fix", today="2026-03-10")
"""
    env = {k: v for k, v in os.environ.items() if not k.startswith("CODE_REVIEW_")}
    def writer(label):
        return subprocess.Popen([sys.executable, "-c", code, str(tmp_path), label],
                                cwd=CLI.parent, env=dict(env, CODE_REVIEW_HOME=str(tmp_path / label)))
    import time
    first = writer("first")
    for _ in range(200):
        if (tmp_path / "writing").exists():
            break
        time.sleep(0.01)
    assert (tmp_path / "writing").exists()
    second = writer("second")
    assert first.wait(timeout=10) == second.wait(timeout=10) == 0
    result = (project / "FINDINGS.md").read_text(encoding="utf-8")
    assert "first [P2]" in result and "second [P2]" in result


@pytest.mark.integration
def test_review_resume_and_explicit_test_material(cli):
    run, project, env = cli
    tests = project / "tests"
    tests.mkdir()
    (tests / "test_one.py").write_text("assert 5 <= 5", encoding="utf-8")
    (project / "guide.md").write_text("# Before\nnot selected\n# Limit\nInclude 5.", encoding="utf-8")
    data = run("analyze", ".", "--test-file", "tests/test_one.py", "--document", "guide.md#Limit",
               "--show-request")
    assert "assert 5 <= 5" in str(data["requests"]) and "not selected" not in str(data["requests"])
    args = ["review", ".", "--passes", "data", "correctness", "--max-requests", "1"]
    first = run(*args, rc=2)
    assert first["pending"] == [2]
    second = run(*args, "--resume", first["record_id"])
    assert second["complete"] and not second["parsed"]["comparison"][0]["missing"]
    assert run("status", second["record_id"])["requests"] == 1


@pytest.mark.integration
def test_cpp_opt_in_and_matching_preview(cli):
    run, project, env = cli
    (project / "a.cpp").write_text("int i;", encoding="utf-8")
    (project / "a.h").write_text("extern int i;", encoding="utf-8")
    (project / "secrets.h").write_text("do not send", encoding="utf-8")
    (project / "a.py").unlink()
    empty = run("analyze", ".", "--format", "ci")
    assert empty["status"] == "empty" and not empty["complete"]
    info = run("review", ".", "--cpp", "--explain-selection")
    assert info["files"] == ["a.cpp", "a.h"] and "secrets.h" in info["selection"]
    run("review", ".", "--confirm", info["preview_id"], rc=1, plain=True)


@pytest.mark.integration
def test_issue_lifecycle_across_snapshots(cli):
    run, project, env = cli
    first = run("analyze", ".", "--no-verify")
    rid = first["record_id"]
    decision = run("judge", rid, "--item", "1", "--decision", "reject", "--reason", "example")
    assert decision[0]["manual"]["decision"] == "reject"
    (project / "a.py").write_text("x = 2", encoding="utf-8")
    second = run("analyze", ".")
    sid = second["record_id"]
    assert run("judge", sid)[0]["manual"]["decision"] == "recheck"
    assert run("compare", rid, sid)[0]["status"] == "recurring"
    assert run("reparse", sid)["recovered"] == 1


@pytest.mark.integration
def test_ci_threshold_includes_verified_carry_without_calling_model(cli):
    run, project, env = cli
    result = run("batch", "--format", "json")
    assert result["complete"] and result["requests"] == 1
    repaired = run("batch", "--repair", "--format", "ci", "--fail-on", "P2", rc=3)
    assert repaired["complete"] and repaired["requests"] == 0
    assert repaired["counts"]["P2"] == 1 and repaired["schema"] == 1


@pytest.mark.integration
def test_registry_failure_does_not_replace_mining_dataset(cli):
    run, project, env = cli
    path = Path(env["CODE_REVIEW_HOME"]) / "patterns" / "data" / "findings.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text("original", encoding="utf-8")
    Path(env["CODE_REVIEW_REGISTRY"]).write_text('{"projects":{},"projects":{}}', encoding="utf-8")
    run("patterns", "extract", plain=True, rc=1)
    assert path.read_text(encoding="utf-8") == "original"
