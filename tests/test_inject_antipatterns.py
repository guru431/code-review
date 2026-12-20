from conftest import _load

crm = _load("code_review_multi", "code-review-multi.py")


def test_absent_returns_empty(tmp_path):
    assert crm._load_known_antipatterns(tmp_path) == ""


def test_present_returns_section(tmp_path):
    (tmp_path / "known-antipatterns.md").write_text("## Грабли\n- [AP-001] X", encoding="utf-8")
    out = crm._load_known_antipatterns(tmp_path)
    assert "AP-001" in out and out.startswith("\n\n")


def test_effective_prompt_has_base():
    assert crm.SYSTEM_PROMPT in crm.effective_system_prompt()
