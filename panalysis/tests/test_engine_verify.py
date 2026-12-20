import inspect

import pytest

from panalysis import engine
from panalysis.engine import merge_verdicts, split_verdicts, verification_note


def test_keeps_only_confirmed_logic():
    logic = [
        {"dimension": "logic", "severity": "P1", "description": "реальный баг"},
        {"dimension": "logic", "severity": "P1", "description": "теоретический"},
    ]
    verdicts = [{"real": True}, {"real": False}]
    out = merge_verdicts(logic, verdicts)
    assert len(out) == 1 and out[0]["description"] == "реальный баг"


def test_missing_verdict_defaults_drop():
    logic = [{"dimension": "logic", "severity": "P1", "description": "x"}]
    out = merge_verdicts(logic, [])
    assert out == []


def test_rate_limited_is_pending_not_rejected():
    logic = [
        {"dimension": "logic", "description": "подтверждённая"},
        {"dimension": "logic", "description": "опровергнутая"},
        {"dimension": "logic", "description": "не успели проверить"},
    ]
    verdicts = [{"real": True}, {"real": False},
                {"pending": True, "rate_limited": True}]
    confirmed, rejected, pending = split_verdicts(logic, verdicts)
    assert [f["description"] for f in confirmed] == ["подтверждённая"]
    assert [f["description"] for f in rejected] == ["опровергнутая"]
    assert [f["description"] for f in pending] == ["не успели проверить"]


def test_missing_verdict_is_pending_without_rejection():
    logic = [{"dimension": "logic", "description": "x"}]
    confirmed, rejected, pending = split_verdicts(logic, [])
    assert (confirmed, rejected, pending) == ([], [], logic)


@pytest.mark.parametrize(("content", "finish"), [
    ('{"real": "false"}', "stop"),
    ('{"real": null}', "stop"),
    ('{"real": false}', "length"),
    ('{"real": false}\n[unfinished', "stop"),
])
def test_invalid_critic_response_keeps_finding_as_unverified(monkeypatch, content, finish):
    monkeypatch.setattr(engine.crm, "call_gateway", lambda *args, **kwargs: {
        "response": {"choices": [{"finish_reason": finish, "message": {"content": content}}]},
    })
    finding = {"dimension": "logic", "description": "x"}
    verdicts = engine.verify_logic([finding])
    assert split_verdicts([finding], verdicts) == ([finding], [], [])
    assert finding["verification"] == "unverified"


def test_verification_note_admits_single_source_when_alias_is_the_same():
    analysis = inspect.signature(engine.analyze_glm).parameters["alias"].default
    verify = inspect.signature(engine.verify_logic).parameters["alias"].default
    assert analysis == verify
    note = verification_note()
    assert analysis in note
    assert "single source" in note.lower()


def test_verification_note_names_cross_check_when_aliases_differ():
    note = verification_note("review-a", "review-b")
    assert "review-a" in note and "review-b" in note
    assert "single source" not in note.lower()


SOURCES = {
    "examples/store/app/page.php": "\n".join(f"line{i}" for i in range(1, 201)),
    "demo/app.py": "print(1)\n",
}


def test_fragment_comes_only_from_files_sent_to_analysis():
    for path in (".env", "other/.env", "../other/.env", "/example/.env"):
        assert engine._source_fragment(SOURCES, path, "1") == ""


def test_fragment_found_for_nested_registry_project():
    frag = engine._source_fragment(SOURCES, "examples/store/app/page.php", "100")
    assert "100: line100" in frag and "50: line50" in frag and "49: line49" not in frag

    assert engine._source_fragment(SOURCES, "app/page.php", "100") == frag


def test_verifier_and_analysis_spend_project_analysis_budget(monkeypatch):
    keys = []

    def fake(spec, system, user, key_name=None):
        keys.append(key_name)
        content = '{"real": true}' if system == engine.VERIFY_SYSTEM else '{"findings": []}'
        return {"response": {"choices": [{"message": {"content": content},
                                           "finish_reason": "stop"}]}}

    monkeypatch.setattr(engine.crm, "call_gateway", fake)
    engine.verify_logic([{"file": "demo/app.py", "lines": "1"}], sources=SOURCES)
    engine.analyze_glm([("demo/app.py", "print(1)\n")], "", "demo", False)
    assert keys == ["analysis"] * 2
