"""Synthetic input and transport contracts for the public entry points."""
import importlib
import io
import json
from pathlib import Path

import pytest

import crutils
import review_config as config
from review_inputs import read_projects

crm = importlib.import_module("code-review-multi")


def test_sensitive_values_and_preserved_source_lines():
    marker = "demo" * 4
    label = "PGP PRIVATE KEY BLOCK"
    redis_password = "x"
    cases = ['jwtSecret = br"""one\n%s"""', "smtpPassword = f'%s'", "AccountKey=%s",
             "credentials=%s", "api_key_prod=%s", "secret-data=%s", "PASSWORD=%s(ab",
             "DB_PASSWORD=foo[%s", "https://:%s@host", f"redis://user:{redis_password}@%s@host",
             "Authorization: Basic %s", "<password>%s</password>", '{"auth": "%s"}',
             r'{\"password\":\"%s with spaces\"}', "xoxp-%s-more", "xapp-%s-more",
             f"-----BEGIN {label}-----\n%s\n-----END {label}-----"]
    for case in cases:
        source = case % marker
        masked = crutils.mask_secrets(source)
        assert marker not in masked and masked.count("\n") == source.count("\n"), case
    assert "Z" * 16 not in crutils.mask_secrets("ASIA" + "Z" * 16)
    for name in ("authorization", "cookie", "auth", "AccountKey", "credentials", "jwtSecret"):
        assert marker not in json.dumps(crutils.mask_structure({name: marker}))


def test_literal_exclusions_and_minified_sources(tmp_path, monkeypatch):
    reg = tmp_path / "projects.json"
    monkeypatch.setattr(crm, "REGISTRY", reg)
    reg.write_text(json.dumps({"projects": {"demo": {"path": ".", "review_exclude":
                   [" ./api//[id]/ ", " ./normal//*.py "]}}}), encoding="utf-8")
    assert crm._review_excluded(tmp_path / "api/[id]/index.py")
    assert crm._review_excluded(tmp_path / "normal/test.py")
    for rel in (".docker/config.json", ".kube/config.yaml", "service-account-01.json",
                "vars.tfvars.json", "token.json", "main.min.css", "bundle.min.js"):
        assert not crm._passes_filter(tmp_path / rel, root=tmp_path, blob=b"text")
    reg.write_text('{"projects":{"p":{"path":".","review_exclude":["./"]}}}', encoding="utf-8")
    with pytest.raises(ValueError):
        read_projects(reg)


def test_generated_source_cap_is_visible(tmp_path, monkeypatch):
    monkeypatch.setenv("CODE_REVIEW_MAX_SOURCE_BYTES", "10")
    file = tmp_path / "generated.sql"
    selected = crm.SelectionResult(tmp_path)
    assert not crm._passes_filter(file, root=tmp_path, blob=b"a" * 11, result=selected)
    assert selected.selection[str(file)] == "too_large"


def test_separate_proof_from_evidence_and_rescue_prefixed_json():
    item = dict(file="a.py", lines="2-5", severity="critical", description="wrong", suggestion="fix")
    rows = [dict(item, evidence="x = 1\nf(x)"), dict(item, evidence="missing")]
    response = json.dumps(dict(findings=rows))
    args = dict(validate_review=True, files=[("a.py", "    x = 1\n    f(x)")])
    parsed = crm.parse_findings(response, **args)
    assert not parsed.get("_partial") and parsed["unverified_count"] == 1
    assert parsed["findings"][0]["severity"] == "P1"
    partial = crm.parse_findings("[model] " + response, **args)
    assert partial["_partial"] and len(partial["findings"]) == 2
    rows[0]["file"] += "\nsource dump"
    result = crm.parse_findings(json.dumps(rows), **args)
    assert result["findings"][0]["file"] == "a.py" and result["_partial"]


def test_analysis_outbound_hook_for_every_section(tmp_path, monkeypatch):
    from panalysis import context, engine
    marker = "fixture_label"
    sent = []
    def capture(req, timeout):
        sent.append(json.loads(req.data)["messages"])
        return io.BytesIO(b'{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}]}')
    monkeypatch.setattr(config, "mask_outbound", lambda text: text.replace(marker, "[hidden]"))
    monkeypatch.setattr(engine.crm.transport, "urlopen", capture)
    (tmp_path / "README.md").write_text(marker, encoding="utf-8")
    intent = context.load_intent_context(tmp_path, "demo")
    sources = [("a.py", "run(" + marker + ")")]
    system, user = engine.analysis_messages(sources, intent, "demo", False, tmp_path, "demo")
    engine.crm.call_gateway(config.MODELS[config.MODEL], system, user)
    engine.verify_logic([dict(file="a.py", lines="1", description=marker)], sources=dict(sources))
    assert len(sent) == 2 and marker not in json.dumps(sent)
    assert all("[hidden]" in pair[1]["content"] for pair in sent)


def test_no_redirect_and_bounded_deadline(monkeypatch):
    transport = crm.transport
    assert transport.NoRedirect().redirect_request(None, None, 307, "", {}, "https://example.invalid") is None
    for bad in ("http://example.invalid", "https://host:99999/", "https://localhost?a=b", "https://x#"):
        with pytest.raises(ValueError):
            transport.endpoint(bad)
    waits = []
    def fake(req, timeout):
        waits.append(timeout)
        return io.BytesIO(b"12345")
    monkeypatch.setattr(transport, "urlopen", fake)
    monkeypatch.setattr(transport, "MAX_RESPONSE_BYTES", 4)
    monkeypatch.setattr(transport.time, "time", lambda: 10.0)
    with pytest.raises(ValueError, match="size limit"):
        transport.send(None, 600, 13)
    assert waits == [3]
    assert crm._parse_retry_after({"retry-after": "Thu Jan  1 00:01:00 1970"}) == 50
    assert crm._parse_retry_after({"retry-after": "Thu, 01 Jan 1959 00:01:00 GMT"}) == 0


def test_explicit_context_stays_inside_root_and_skips_fenced_headings(tmp_path, monkeypatch):
    from panalysis import context
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test.cpp").write_text("assert(true);", encoding="utf-8")
    (tmp_path / "spec.md").write_text("## Title\n~~~\n# example\n~~~\nrequired\n## Other\nomit", encoding="utf-8")
    monkeypatch.setattr(crm, "_git_tracked_paths", lambda path: None)
    monkeypatch.setattr(config, "cpp", True, raising=False)
    monkeypatch.setattr(config, "documents", ["spec.md#Title"], raising=False)
    monkeypatch.setattr(config, "test_files", ["tests/test.cpp"], raising=False)
    intent = context.collect_context(tmp_path, "demo")
    assert "required" in intent.text and "omit" not in intent.text and "assert(true)" in intent.text
    monkeypatch.setattr(config, "test_files", ["/tests/test.cpp"])
    with pytest.raises(ValueError, match="excluded test"):
        context.collect_context(tmp_path, "demo")


@pytest.mark.integration
def test_real_staging_selection_and_changed_lines(tmp_path, monkeypatch):
    from review_inputs import run_git
    def git(*args):
        run_git(tmp_path, *args, check=True, timeout=10)
    git("init", "-q")
    names = {"legacy.py": "cp1251", "wide.py": "utf-16"}
    for file, encoding in names.items():
        (tmp_path / file).write_text("a\nb\nстарое\n", encoding=encoding)
    git("add", ".")
    git("-c", "user.name=Demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", "example")
    for file, encoding in names.items():
        (tmp_path / file).write_text("a\nb\nновое\n", encoding=encoding)
    (tmp_path / "secret.py").write_text("private", encoding="utf-8")
    (tmp_path / "binary.py").write_bytes(b"abc\0d")
    git("add", ".")
    monkeypatch.setattr(config, "changed_lines", True, raising=False)
    result = crm.select_diff(staged=True, directory=tmp_path)
    assert {Path(p).name: v for p, v in result.selection.items()} == {"secret.py": "private", "binary.py": "binary"}
    assert result.changes == {p: [(3, 3)] for p in names}
    row = dict(file="legacy.py", description="wrong", lines="1-3", evidence="новое", suggestion="fix")
    parsed = crm.parse_findings(json.dumps([row]), validate_review=True, files=result.files, selected=result)
    assert parsed["findings"][0]["relation"] == "changed"
    assert not crm.select_files(tmp_path).changes


def test_framing_keeps_many_small_inputs_inside_the_budget():
    files = [(f"folder_{i}/long_module_name.py", "run()") for i in range(120)]
    parts = crutils.greedy_partition(files, 2048)
    assert len(parts) > 1
    assert all(len(crm.build_user_message(part)) <= 2048 for part in parts)
    assert sorted(f for part in parts for f in part) == sorted(files)
