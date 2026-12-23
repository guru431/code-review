"""Regression tests spanning collection, journals, batch state and log parsing."""
import json
import subprocess
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

import crutils
from conftest import _load
from patterns import extract, promote, signatures

crm = _load("code_review_backlog_multi", "code-review-multi.py")
cr = _load("code_review_backlog_cron", "code-review-cron.py")


@pytest.fixture
def tmp_path(tmp_path_factory):
    with TemporaryDirectory(dir=tmp_path_factory.getbasetemp()) as directory:
        yield Path(directory)


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16", "utf-32", "cp1251"])
def test_source_reader_decodes_windows_text_and_normalizes_newlines(tmp_path, encoding):
    path = tmp_path / "module.ps1"
    path.write_bytes("# пример\r\nWrite-Output 1\r\n".encode(encoding))
    assert crm._read_text(path) == "# пример\nWrite-Output 1\n"


@pytest.mark.parametrize("raw", [b"x\x00=\x001\x00", b"\xff\x00\x01\x02"])
def test_source_reader_rejects_binary_with_source_extension(tmp_path, raw):
    path = tmp_path / "module.py"
    path.write_bytes(raw)
    assert crm._read_text(path) is None


def test_undecodable_git_names_fail_visibly_instead_of_disappearing(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()

    def run(cmd, **kwargs):
        if kwargs.get("errors") == "strict":
            raise UnicodeDecodeError("utf-8", b"\xff.py", 0, 1, "invalid byte")
        return subprocess.CompletedProcess(cmd, 0, "\ufffd.py\0", "")

    monkeypatch.setattr(crm.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="UTF-8"):
        crm._git_tracked_paths(tmp_path)
    with monkeypatch.context() as local:
        local.chdir(tmp_path)
        with pytest.raises(SystemExit, match="UTF-8"):
            crm.collect_diff_files()


@pytest.mark.parametrize("kind", ["encoding", "io", "shape"])
def test_seen_store_unreadable_or_nonmapping_is_empty(tmp_path, monkeypatch, kind):
    path = tmp_path / "seen.json"
    path.write_bytes(b"\xff" if kind == "encoding" else b"[]")
    if kind == "io":
        original = Path.read_text

        def read_text(self, *args, **kwargs):
            if self == path:
                raise OSError("temporarily unavailable")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", read_text)
    assert crutils.load_seen(path) == {}


def test_insertion_respects_open_blocks_with_preamble_and_closed_blocks():
    header = "# Findings\n\n<!-- old:begin -->\nold\n<!-- old:end -->\n\n"
    marker = "<!-- current:begin -->\nGenerated preamble.\n\n"
    text = header + marker + "## generated finding\n"
    assert crutils.first_section_offset(text) == len(header)
    closed = header + "## ordinary finding\n"
    assert crutils.first_section_offset(closed) == len(header)


def test_cleanup_last_closed_entry_preserves_canonical_header(tmp_path):
    path = tmp_path / "FINDINGS.md"
    path.write_text("# Findings\n\n## done\n**Status:** done\n", encoding="utf-8")
    assert crutils.cleanup_findings_md(tmp_path) == 1
    assert path.read_text(encoding="utf-8") == "# Findings\n\n"


def test_salvage_recovers_findings_after_unmatched_closing_brace():
    finding = {"file": "demo/a.py", "description": "valid finding"}
    text = '{"findings": [}, ' + json.dumps(finding) + ', {"truncated":'
    assert crm._salvage_findings(text) == [finding]


def _cli(tmp_path, monkeypatch):
    monkeypatch.setattr(crm.sys, "argv", ["multi", "gateway", "demo"])
    monkeypatch.setattr(crm, "MODELS", {"gateway": {"channel": "gateway", "role": "review"}})
    monkeypatch.setattr(crm, "VSC_ROOT", tmp_path)
    monkeypatch.setattr(crm, "LOG_DIR", tmp_path)
    (tmp_path / "demo").mkdir()
    monkeypatch.setattr(crm, "collect_files", lambda _: [("demo/a.py", "x = 1")])
    monkeypatch.setattr(crm, "effective_system_prompt", lambda *args: "system")

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 11, 16, 12, 34, 56, 123456)

    monkeypatch.setattr(crm, "datetime", FrozenDatetime)


def test_cli_exposes_rate_limit_delay(tmp_path, monkeypatch, capsys):
    _cli(tmp_path, monkeypatch)

    def limited(*args):
        raise crm.RateLimited(429, 120, {})

    monkeypatch.setattr(crm, "call_gateway", limited)
    assert crm.main() == 1
    stderr = capsys.readouterr().err
    assert "429" in stderr and "120" in stderr and "retry" in stderr.lower()


def test_repeated_cli_runs_keep_both_raw_responses(tmp_path, monkeypatch):
    _cli(tmp_path, monkeypatch)
    answers = iter(["first", "second"])

    def answer(*args):
        content = json.dumps({"summary": next(answers), "findings": []})
        return {"elapsed_s": 1, "response": {"choices": [
            {"message": {"content": content}, "finish_reason": "stop"},
        ]}}

    monkeypatch.setattr(crm, "call_gateway", answer)
    assert crm.main() == crm.main() == 0
    logs = [json.loads(p.read_text(encoding="utf-8")) for p in tmp_path.glob("multi-review_*.log")]
    assert {x["parsed"]["summary"] for x in logs} == {"first", "second"}


def test_checkpoint_survives_general_filesystem_failure(monkeypatch, capsys):
    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(cr.runstate, "save_run", fail)
    cr.checkpoint({})
    assert "disk full" in capsys.readouterr().err


def test_disabled_telegram_also_blocks_error_notifications(monkeypatch):
    monkeypatch.setattr(cr, "TELEGRAM_ENABLED", False)
    sent = []
    monkeypatch.setattr(cr.config, "notify", sent.append)
    cr.send_telegram_error("failed")
    assert sent == []


def test_digest_counts_only_successfully_completed_projects(tmp_path, monkeypatch):
    state = cr.runstate.new_run("default", "2026-11-16", ["ok", "failed"], now=1000)
    state["completed"] = ["ok", "failed"]
    state["errors"] = {"failed": "HTTP 500"}
    for name in state["queue"]:
        cr.runstate.project_entry(state, name, "sig", 1)
    monkeypatch.setattr(cr, "LOG_PATH", cr.ROOT / ".tmp" / "dummy.log")
    sent = []
    monkeypatch.setattr(cr.config, "notify", sent.append)
    cr.send_telegram_digest(state, None, [])
    assert "across 1 projects" in sent[0]
    assert "1 failed" in sent[0]


def test_repair_ignores_proof_references_missing_legacy_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(cr, "RAW_DIR", tmp_path)
    state = {"projects": {}, "repair_baseline": {"demo": {"demo/a.py": {"sha256": "hash"}}}}
    assert cr.repair_baseline(state) == {"demo": {}}


@pytest.mark.parametrize("spec", ["bad", 42, ["bad"]])
def test_pattern_extraction_uses_alias_when_spec_is_not_a_mapping(tmp_path, spec):
    path = tmp_path / "review.json"
    path.write_text(json.dumps({"target": "demo", "spec": spec, "alias": "modelB",
                               "parsed": {"findings": [{"file": "a.py", "description": "bug", "suggestion": "fix"}]}}))
    assert extract.parse_log(path)[0]["model"] == "modelB"


def test_cron_model_fallback_uses_target_when_project_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(extract, "_ALIAS_BY_SUFFIX", {"-modelB": "modelB"})
    raw = tmp_path / "code-review-cron_raw"
    raw.mkdir()
    path = raw / "demo-modelB_2026-11-16_p1of1.json"
    path.write_text(json.dumps({"target": "demo", "parsed": {"findings": [{"file": "a.py", "description": "bug", "suggestion": "fix"}]}}))
    assert extract.parse_log(path)[0]["model"] == "modelB"


def test_signature_typo_does_not_write_an_empty_detector(tmp_path):
    catalog, candidates = tmp_path / "catalog.json", tmp_path / "candidates.json"
    signatures.save_signatures(catalog, {"AP-001": ["existing"]})
    signatures.save_signatures(candidates, {"correct": ["candidate"]})
    with pytest.raises(ValueError, match="missing"):
        promote.record_signature("AP-002", "missing", catalog, candidates)
    assert signatures.load_signatures(catalog) == {"AP-001": ["existing"]}
    assert signatures.load_signatures(candidates) == {"correct": ["candidate"]}
