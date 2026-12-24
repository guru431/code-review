"""Offline catalog lifecycle with explicit permission changes."""
import io
import json
from types import SimpleNamespace

import pytest

import review
import review_transport
from crutils import finding_hash, project_root_hash
from patterns import autopromote as ap, catalog_build as catalog, extract, manage, promote, signatures, store
from patterns.evidence import summarize_evidence


@pytest.fixture
def workspace(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    root = home / "patterns"
    data = root / "data"
    data.mkdir(parents=True)
    (home / "projects.json").write_text('{"projects":{}}', encoding="utf-8-sig")
    requests, replies = [], []
    def send(request, timeout):
        requests.append(json.loads(request.data))
        assert replies, "Unexpected network request"
        message = json.dumps(replies.pop(0))
        result = dict(choices=[dict(message=dict(content=message), finish_reason="stop")])
        return io.BytesIO(json.dumps(result).encode())
    monkeypatch.setattr(review_transport, "urlopen", send)
    def run(*argv, rc=0):
        capsys.readouterr()
        status = review.main(["--home", str(home), "patterns", *argv])
        output = capsys.readouterr()
        assert status == rc, (output.err, output.out)
        return json.loads(output.out) if output.out else None
    run("build")
    return SimpleNamespace(home=home, root=root, data=data, run=run, requests=requests, replies=replies)


def test_revoke_unregistered_project_and_legacy_links(workspace):
    w = workspace
    old = "a" * 64
    fix = dict(project="moved", project_root_hash=old, commit="demo", status="removed", title="fix")
    (w.data / "fixed_corpus.jsonl").write_text(json.dumps(fix), encoding="utf-8")
    store.save(w.data / "confirmed.json", [extract.fix_id(fix)])
    store.save(w.data / "members.json", {"former": dict(root="", project="moved", file="x.py", legacy="legacy")})
    store.save(w.data / "candidate_signatures.json", {"old": ["former", "legacy"]})
    store.save(w.data / "catalog_signatures.json", {"AP-001": ["legacy"], "AP-002": ["b", "c", "former"]})
    (w.root / "CANDIDATES.md").write_text("- **old** [python] [P2] — detect: sample\n", encoding="utf-8")
    sources = [dict(project=p, file="x.py", hash=p, directory="", root="", model=model)
               for p, model in (("b", "glm"), ("c", "qwen"), ("moved", "glm"))]
    store.save(w.data / "evidence.json", {
        "AP-001": {"sources": sources, "fixes": [{"root": old}]},
        "AP-002": {"sources": sources, "fixes": []}})
    assert w.run("revoke", "moved")["inactive"] == ["AP-001"]
    assert store.load(w.data / "confirmed.json", [])
    result = w.run("revoke", "moved", "--apply")
    assert result["inactive"] == ["AP-001"] and result["candidates"] == {"old": 0}
    assert "old" not in (w.root / "CANDIDATES.md").read_text(encoding="utf-8")
    assert not store.load(w.data / "members.json", {})
    assert not store.load(w.data / "confirmed.json", [])
    assert not store.load(w.data / "catalog_signatures.json", {})["AP-001"]
    assert "AP-001" not in (w.root / "known-antipatterns.md").read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown project"):
        w.run("revoke", "typo")


def test_decide_reactivates_rule_and_preserves_fenced_text(workspace):
    w = workspace
    path = w.root / "CATALOG.md"
    source = path.read_text(encoding="utf-8").replace("**Status:** hypothesis\n", "")
    sample = "~~~\n## not a section\n### AP-888 · fake [python] [P1]\n**Status:** obsolete\n~~~"
    path.write_text(source + sample + "\n**Directories:** 8", encoding="utf-8")
    store.save(w.root / "inactive.json", ["AP-002"])
    sources = [dict(root="", project=p, directory="", file="a.py", model="glm", hash=p) for p in ("a", "b")]
    store.save(w.data / "evidence.json", {"AP-002": {"sources": sources, "fixes": [{"commit": "abc"}]}})
    w.run("decide", "AP-002", "verify", "--reason", "fix checked")
    assert store.load(w.root / "inactive.json", []) == []
    updated = path.read_text(encoding="utf-8")
    assert sample in updated and updated.count("**Directories:**") == 1
    assert catalog.parse_catalog(updated)[1]["status"] == "verified"
    assert catalog.gate_violations(updated.replace("verified", "verified extra"))
    assert promote.next_ap_id(updated + "\nLDAP-389 IMAP-993", ["AP-007"]) == "AP-008"
    assert any("signatures" in warning for warning in w.run("inspect")["warnings"])


def test_model_aliases_identities_and_small_corpora(monkeypatch, tmp_path):
    monkeypatch.setenv("CODE_REVIEW_MODEL_FAMILIES", '{"local-model":"custom"}')
    assert [ap.family(m) for m in ("us.anthropic.claude-3", "o4-mini", "local-model",
                                   "codestral-small", "meta/llama-3", "grok-fast")] == [
        "claude", "gpt", "custom", "mistral", "llama", "grok"]
    source = dict(project="p", file="src/a.py", line=10, model="o3", description="wrong")
    assert signatures.observation(source) == signatures.observation(dict(source, line=11, model="gpt"))
    metrics = summarize_evidence([source, dict(source, file="SRC/A.py", model="glm")], [], {})
    assert metrics["locations"] == metrics["directories"] == 1
    for size in (1, 7, 10):
        idx = ap.Index(["failure parsing input after stale context format source line"] + ["another"]*(size-1))
        assert idx.search(ap.tokens("failure parsing input"), 1) == [0]
    reg = tmp_path / "registry.json"
    reg.write_text('{"projects":{"a":{"path":"."},"b":{"path":"./b"}}}', encoding="utf-8-sig")
    assert ap.project_groups(reg) == {"a": "a", "b": "a"}


def test_promote_filters_inactive_and_confirms_exact_requests(workspace, monkeypatch):
    w = workspace
    findings = [dict(project=p, model=m, file="file.py", description="recurring defect " + p)
                for p, m in (("a", "glm"), ("b", "qwen"))]
    monkeypatch.setattr(extract, "collect", lambda *a, **k: findings)
    monkeypatch.setattr(extract, "allowed", lambda *a: True)
    candidates = [f"issue {n}" for n in range(7)]
    (w.root / "CANDIDATES.md").write_text("".join(
        f"- **{title}** [python] [P2] — detect: recurring defect\n" for title in candidates), encoding="utf-8")
    store.save(w.data / "candidate_signatures.json", {title: [finding_hash(f) for f in findings] for title in candidates})
    store.save(w.root / "inactive.json", ["AP-001"])
    args = ["promote", "--max-requests", "1"]
    preview = w.run(*args, "--show-request")
    assert preview["initial_requests"] == 1 and preview["deferred"] == 2
    assert "AP-001" not in str(preview["requests"]) and "AP-002" in str(preview["requests"])
    assert not w.requests
    w.replies.append({"verdicts": [{"id": f"C{i}", "real": False, "reason": "example"} for i in range(1, 6)]})
    w.run(*args, "--confirm", preview["preview_id"])
    assert w.requests == preview["requests"]
    assert store.load(w.data / "promote-next.json", None) == "issue 5"
    findings[0]["description"] = "changed"
    with pytest.raises(ValueError, match="Preview changed"):
        w.run(*args, "--confirm", preview["preview_id"])
    assert len(w.requests) == 1


def test_refresh_unknown_model_and_rejected_hashes(workspace, monkeypatch):
    w = workspace
    findings = [dict(project="p", model="unknown-local", file="app.py", description=f"failure {i}") for i in range(6)]
    monkeypatch.setattr(extract, "collect", lambda *a, **k: findings)
    monkeypatch.setattr(extract, "allowed", lambda *a: True)
    candidate = dict(title="Example", detect="condition", member_indices=[0, 1])
    key = signatures.stable_id(dict(candidate, platform="python"))
    store.save(w.data / "candidate_signatures.json", {key: ["old"]})
    preview = w.run("refresh", "--show-request")
    assert preview["platforms"] == {"python": 6}
    w.replies.append({"candidates": [candidate]})
    w.run("refresh", "--confirm", preview["preview_id"])
    assert preview["requests"] == w.requests
    table = store.load(w.data / "candidate_signatures.json", {})
    assert "old" not in table[key] and table["rejected:" + key] == ["old"]
    assert w.run("inspect")["unknown_models"] == ["unknown-local"]
    waiting = w.run("promote", "--dry-run")
    assert waiting["waiting"][0]["unknown_models"] == ["unknown-local"]
    findings.append(dict(findings[0], model="o3"))
    w.run("refresh")
    assert w.run("inspect")["candidates"][0]["families"] == ["gpt"]


def test_evaluate_disambiguates_paths_and_rejects_empty(tmp_path):
    versions = [tmp_path / name / "CATALOG.md" for name in ("one", "two")]
    samples = tmp_path / "samples.json"
    labels = dict(rule="AP-001", defect="bad", correct="good")
    def write(ratings):
        samples.write_text(json.dumps([dict(labels, ratings=ratings)]), encoding="utf-8")
    write({"CATALOG.md": {"defect": True}})
    with pytest.raises(FileNotFoundError):
        manage.evaluate(samples, versions)
    for path in versions:
        path.parent.mkdir()
        path.write_text("", encoding="utf-8")
        with pytest.raises(ValueError):
            manage.evaluate(samples, [path])
        path.write_bytes(catalog.SEED.read_bytes())
    with pytest.raises(ValueError, match="Ambiguous"):
        manage.evaluate(samples, versions)
    write({versions[0].as_posix(): {"defect": True}, versions[1].as_posix(): {"defect": False}})
    report = manage.evaluate(samples, versions)
    assert report[str(versions[0])]["correct"] == 1 and report[str(versions[1])]["misses"]


def test_duplicate_uses_only_cited_rows_and_fixes():
    sources = [dict(file=f"{i}.py", project="p", model="glm") for i in range(8)]
    g = dict(members=list(range(8)), shown=[2, 4], evidence=[6], fixed=[3])
    for target in ("AP-002", "C1"):
        v = dict(real=True, members=["M2"], fixed=["X1"], duplicate_of=target)
        decision = ap.decide({}, g, v, sources, {"AP-002"})
        assert decision["conf"] == [sources[4]] and decision["fixed"] == [3]


def test_transaction_boundary_and_non_confirmable_fixes(tmp_path, monkeypatch):
    root = tmp_path / "store"
    for path in (tmp_path / "outside", root / "../outside"):
        with pytest.raises(ValueError):
            with store.transaction(root, [path]):
                pytest.fail("outside scope")
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    monkeypatch.setattr(extract, "registered_projects", lambda: {"demo": project})
    monkeypatch.setattr(extract, "allowed", lambda name: True)
    monkeypatch.setattr(extract, "mining_roots", lambda: {project_root_hash(project): "demo"})
    patch = ("commit " + "1"*40 + "\ndiff --git FINDINGS.md FINDINGS.md\n@@\n"
             "-## Declined\n-**Status:** done (wontfix)\n-## Moved\n-**Status:** open\n"
             "diff --git FINDINGS-archive.md FINDINGS-archive.md\n+## Moved\n")
    monkeypatch.setattr(extract, "run_git", lambda *a, **k: SimpleNamespace(stdout=patch, returncode=0))
    assert [f["status"] for f in extract.build_fixed_corpus()] == ["declined", "archived"]
