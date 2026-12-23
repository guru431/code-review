"""Exercise the outbound boundary with synthetic logs and an offline fake model."""
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

import review_config
from patterns import autopromote, catalog_build, extract, refresh, signatures


def _fingerprint(path):
    return hashlib.sha256(os.path.normcase(str(path.resolve())).encode("utf-8")).hexdigest()


def _log(logs, name, root, findings, *, scheduled=False):
    obj = {
        "target": "same",
        "alias": "default", "timestamp": "2026-03-10T00:00:00",
        "parsed": {"findings": [{"file": f"local/{i}.py", "description": description, "suggestion": "fix"}
                                for i, description in enumerate(findings)]},
    }
    if root:
        obj["project_root_hash"] = _fingerprint(root)
    if scheduled:
        folder = logs / "code-review-cron_raw"
        folder.mkdir(exist_ok=True)
        obj["role"] = "second"
        path = folder / f"{name}.json"
    else:
        obj["spec"] = {"role": "first"}
        path = logs / f"multi-review_{name}.log"
    path.write_text(json.dumps(obj), encoding="utf-8")


def _registry(tmp_path, monkeypatch, entries):
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"projects": entries}), encoding="utf-8")
    monkeypatch.setattr(review_config, "REGISTRY", path)
    monkeypatch.setattr(extract, "PROJECT_REGISTRY", path)
    monkeypatch.setattr(extract, "INTEGRATED", False)


def test_opted_in_checkout_only_and_no_private_metadata(tmp_path, monkeypatch):
    from datetime import datetime
    class Clock(datetime):
        @classmethod
        def now(cls):
            return cls(2026, 3, 11)
    monkeypatch.setattr(extract, "datetime", Clock)
    good = tmp_path / "one" / "same"
    private = tmp_path / "two" / "same"
    unregistered = tmp_path / "three" / "same"
    implicit = tmp_path / "four" / "same"
    entries = {
        "same": {"path": str(good), "allow_patterns": True},
        "closed": {"path": str(private), "allow_patterns": True, "privacy": "private"},
        "implicit": {"path": str(implicit)},
    }
    _registry(tmp_path, monkeypatch, entries)
    logs = tmp_path / "logs"
    logs.mkdir()
    sensitive = "sample" * 4
    _log(logs, "approved", good, ["first", "second", "third", "password=" + sensitive])
    _log(logs, "scheduled", good, ["fifth"], scheduled=True)
    for label, path in (("private", private), ("unregistered", unregistered),
                        ("missing", None), ("implicit", implicit)):
        _log(logs, label, path, ["excluded " + label])
    approved = extract.collect(logs, 30, for_mining=True)
    assert {row["model"] for row in approved} == {"first", "second"}
    assert {row["project"] for row in approved} == {"same"}
    assert len(approved) == 5
    work = tmp_path / "work"
    monkeypatch.setattr(extract, "LOGS_DIR", logs)
    monkeypatch.setattr(refresh, "LOG_PATH", work / "refresh.log")
    monkeypatch.setattr(refresh, "CANDIDATES_MD", work / "CANDIDATES.md")
    monkeypatch.setattr(signatures, "CANDIDATE_SIG", work / "data" / "candidate.json")
    monkeypatch.setattr(signatures, "CATALOG_SIG", work / "data" / "catalog.json")
    monkeypatch.setattr(refresh, "notify", lambda message: True)
    requests = []

    def fake(prompt, timeout):
        requests.append(prompt)
        return json.dumps({"candidates": [{"title": "One issue", "detect": "Test condition",
                                          "member_indices": [0, 1]}]})

    assert refresh.main(["--dry-run"], llm=fake) == 0
    assert not requests and not work.exists()
    assert refresh.main([], llm=fake) == 0
    assert len(requests) == 1
    assert "excluded" not in requests[0] and "local/" not in requests[0]
    assert "first" in requests[0] and "fifth" in requests[0]
    assert sensitive not in requests[0]
    assert next(iter(signatures.load_signatures(signatures.CANDIDATE_SIG))).startswith("candidate-")
    assert autopromote.parse_candidates(refresh.CANDIDATES_MD.read_text(encoding="utf-8"))[0]["detect"] == "Test condition"
    entries["duplicate"] = {"path": str(good), "privacy": "private"}
    _registry(tmp_path, monkeypatch, entries)
    assert extract.collect(logs, 30, for_mining=True) == []


def test_no_side_effects_during_candidate_preview(tmp_path, monkeypatch):
    candidates = tmp_path / "CANDIDATES.md"
    candidates.write_text("- **Issue** [python] [P3] — detect: recurring issue", encoding="utf-8")
    monkeypatch.setattr(autopromote, "CANDIDATES_MD", candidates)
    monkeypatch.setattr(autopromote, "LOG_PATH", tmp_path / "promotion.log")
    monkeypatch.setattr(autopromote, "CATALOG_MD", tmp_path / "CATALOG.md")
    monkeypatch.setattr(autopromote, "REGISTRY", tmp_path / "missing.json")
    monkeypatch.setattr(extract, "PROJECT_REGISTRY", tmp_path / "missing.json")
    monkeypatch.setattr(extract, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(signatures, "CANDIDATE_SIG", tmp_path / "signatures.json")
    assert autopromote.main(["--dry-run"], llm=lambda *args: pytest.fail("unexpected request")) == 0
    assert list(tmp_path.iterdir()) == [candidates]


def test_git_history_read_is_scoped_to_eligible_checkouts(tmp_path, monkeypatch):
    good = tmp_path / "good"
    private = tmp_path / "private"
    for path in (good, private):
        (path / ".git").mkdir(parents=True)
    _registry(tmp_path, monkeypatch, {
        "example": {"path": str(good), "allow_patterns": True},
        "closed": {"path": str(private), "allow_patterns": True, "privacy": "private"},
    })
    seen = []
    sensitive = "sample" * 4

    def fake_git(args, **kwargs):
        seen.append(args)
        return SimpleNamespace(returncode=0, stdout="-## Password=" + sensitive + "\n-Fixed setting\n")

    monkeypatch.setattr(extract.subprocess, "run", fake_git)
    corpus = extract.build_fixed_corpus()
    assert len(seen) == 1 and seen[0][2] == str(good)
    assert seen[0][-3:] == ["--", "FINDINGS.md", "FINDINGS-archive.md"]
    assert len(corpus) == 1 and corpus[0]["project"] == "example"
    assert sensitive not in corpus[0]["title"] and sensitive not in corpus[0]["text"]


def test_malformed_signatures_cannot_be_overwritten_by_a_refresh(tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text('{"id": "wrong type"}', encoding="utf-8")
    with pytest.raises(ValueError):
        signatures.load_signatures(broken)


def test_embedded_build_cannot_replace_missing_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(catalog_build, "INTEGRATED", True)
    missing = tmp_path / "missing.md"
    with pytest.raises(FileNotFoundError):
        catalog_build.initialize_catalog(missing)
    assert not missing.exists()


def test_invalid_reference_cannot_verify_a_hypothesis():
    findings = [{"project": n, "file": "a.py", "model": "first"} for n in ("one", "two")]
    verdict = {"real": True, "generalizable": True, "fixed": ["F1"], "title": "One issue",
               "detect": "Test condition", "symptom": "Silent loss", "avoid": "Check the return value"}
    evidence = {"members": [0, 1], "evidence": [], "fixed": [0]}
    assert autopromote.decide({}, evidence, verdict, findings, set())["action"] == "pending"
    assert autopromote.decide({}, evidence, {"real": "false"}, findings, set())["action"] == "pending"
