
from patterns import refresh
from crutils import finding_hash


def _f(project, desc, file="a/x.py"):
    return {"project": project, "file": file, "description": desc, "category": "bug",
            "severity": "P2", "suggestion": "s", "model": "glm-5.2", "line": 1, "date": "2026-07-01"}


def test_find_new_excludes_known():
    findings = [_f("a", "known bug"), _f("b", "brand new bug")]
    new = refresh.find_new(findings, {finding_hash(findings[0])})
    assert [f["description"] for f in new] == ["brand new bug"]


def test_group_by_platform():
    g = refresh.group_by_platform([_f("a", "d", "a/x.py"), _f("a", "e", "a/y.ps1"), _f("a", "z", "a/z.sh")])
    assert set(g) == {"python", "powershell", "bash"}


def test_synthesize_with_fake_llm():
    findings = [_f("a", "null deref one"), _f("b", "null deref two"), _f("c", "unrelated")]
    fake = lambda prompt, timeout=600: '{"candidates":[{"title":"Null deref","detect":"grep x","member_indices":[0,1]}]}'
    cands = refresh.synthesize("python", findings, llm=fake)
    assert len(cands) == 1 and cands[0]["title"] == "Null deref" and cands[0]["findings"] == 2
    assert cands[0]["member_hashes"]


def test_synthesize_drops_singletons():
    fake = lambda prompt, timeout=600: '{"candidates":[{"title":"Lonely","detect":"d","member_indices":[0]}]}'
    assert refresh.synthesize("python", [_f("a", "x"), _f("b", "y")], llm=fake) == []


def test_synthesize_retries_malformed_response():
    assert refresh.synthesize("python", [_f("a", "x"), _f("b", "y")], llm=lambda *a, **k: "not JSON") is None


def test_synthesize_returns_none_when_llm_is_down():
    assert refresh.synthesize("python", [_f("a", "x"), _f("b", "y")], llm=lambda *a, **k: None) is None


def _patch_main(monkeypatch, tmp_path, tg_rc=0):
    findings = [_f(p, f"bug number {i}") for i, p in enumerate("abcdef")]
    monkeypatch.setattr(refresh.extract, "collect", lambda logs_dir, since, **kwargs: findings)
    monkeypatch.setattr(refresh.extract, "allowed", lambda project: True)
    monkeypatch.setattr(refresh.sig, "CANDIDATE_SIG", tmp_path / "candidate.json")
    monkeypatch.setattr(refresh.sig, "load_signatures", lambda path: {})
    monkeypatch.setattr(refresh.sig, "save_signatures", lambda path, d: None)
    monkeypatch.setattr(refresh, "CANDIDATES_MD", tmp_path / "CANDIDATES.md")
    monkeypatch.setattr(refresh, "LOG_PATH", tmp_path / "refresh.log")
    sent = []

    def fake_send(text):
        sent.append(text)
        return not tg_rc

    monkeypatch.setattr(refresh, "INTEGRATED", True)
    monkeypatch.setattr(refresh, "notify", fake_send)
    return sent


def test_main_reports_llm_outage_and_fails_when_all_platforms_failed(tmp_path, monkeypatch):
    sent = _patch_main(monkeypatch, tmp_path)
    assert refresh.main([], llm=lambda *a, **k: None) == 1
    assert "Synthesis failed for 1 of 1 platforms" in sent[0]


def test_main_logs_notification_failure(tmp_path, monkeypatch):
    _patch_main(monkeypatch, tmp_path, tg_rc=1)
    fake = lambda *a, **k: '{"candidates":[]}'
    assert refresh.main([], llm=fake) == 0
    log = (tmp_path / "refresh.log").read_text(encoding="utf-8")
    assert "Notification delivery failed" in log


def test_append_candidates_dedup(tmp_path):
    c = tmp_path / "CANDIDATES.md"
    c.write_text("# Anti-Pattern Candidates\n\n- **Existing** [python] [P3] — x\n", encoding="utf-8")
    cands = [{"platform": "python", "title": "Existing", "detect": "d", "member_hashes": ["h"], "projects": ["a"], "findings": 2},
             {"platform": "bash", "title": "Fresh", "detect": "d2", "member_hashes": ["h2"], "projects": ["a", "b"], "findings": 3}]
    assert refresh.append_candidates(c, cands) == 1
    txt = c.read_text(encoding="utf-8")
    assert "**Fresh**" in txt and txt.count("**Existing**") == 1
