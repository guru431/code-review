import tempfile
from pathlib import Path

from panalysis.routing import append_analysis_findings_md


def test_writes_logic_and_opt_with_tags():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d)
        findings = [
            {"dimension": "logic", "severity": "P1", "file": "a.py", "lines": "5",
             "description": "рассинхрон", "suggestion": "синхронизировать"},
            {"dimension": "optimization", "severity": "P3", "file": "b.py", "lines": "9",
             "description": "лишний проход", "suggestion": "кэшировать"},
        ]
        append_analysis_findings_md(proj, "demo", findings, date="2026-05-31")
        txt = (proj / "FINDINGS.md").read_text(encoding="utf-8")
        assert "[ANALYSIS-LOGIC]" in txt
        assert "[ANALYSIS-OPT]" in txt
        assert "**Status:** open" in txt

        assert txt.index("ANALYSIS-LOGIC") < txt.index("ANALYSIS-OPT")


def test_preserves_existing_code_review_findings():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d)
        (proj / "FINDINGS.md").write_text(
            "# Findings — demo\nшапка\n\n## 2026-01-01 · code-review demo: старое [P2]\nтекст\n\n",
            encoding="utf-8")
        append_analysis_findings_md(proj, "demo", [{"dimension": "logic", "severity": "P2",
            "file": "a.py", "lines": "1", "description": "новое", "suggestion": "s"}], date="2026-05-31")
        txt = (proj / "FINDINGS.md").read_text(encoding="utf-8")
        assert "старое" in txt and "новое" in txt


def test_artifact_output_does_not_write_findings_md(tmp_path):
    old = "# Findings — demo\nшапка\n\n## 2026-01-01 · старое [P2]\nтекст\n\n"
    (tmp_path / "FINDINGS.md").write_text(old, encoding="utf-8")
    rows = append_analysis_findings_md(tmp_path, "demo", [
        {"dimension": "logic", "severity": "P1", "file": "a.py", "lines": "5",
         "description": "рассинхрон", "suggestion": "s"},
        {"dimension": "feature", "description": "не моя категория"},
    ], date="2026-10-01", output="artifact")
    assert [r["description"] for r in rows] == ["рассинхрон"]
    assert (tmp_path / "FINDINGS.md").read_text(encoding="utf-8") == old
