"""Новые находки не должны попадать внутрь чужого авто-блока.

Инструменты проектов (site: `_tools/deadline_lint.py`, `parity_lint.py`) держат в
FINDINGS.md блок между маркерами `<!-- X:begin … -->` и `<!-- X:end -->` и при
каждом прогоне заменяют всё между ними. Блок стоит сразу под шапкой, и его
открывающий маркер лежит ДО первой `## `-записи — то есть в «шапке», как её
понимала вставка. 26.09.2026 code-review вписал 137 находок между маркером и
заголовком блока deadline-lint: следующий прогон линта стёр бы их все молча.
"""
import sys
from pathlib import Path

CR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CR))

from crutils import first_section_offset  # noqa: E402
from panalysis.routing import append_analysis_findings_md  # noqa: E402

HEADER = "# Findings — demo\nшапка\n\n"
BLOCK = ("<!-- deadline-lint:begin — авто-блок, не редактировать вручную -->\n"
         "## 2026-09-26 · deadline-lint: просроченные замеры [P2]\n"
         "**Status:** open\n"
         "<!-- deadline-lint:end -->\n\n")


def test_offset_steps_back_over_begin_marker():
    text = HEADER + BLOCK
    assert text[first_section_offset(text):].startswith("<!-- deadline-lint:begin")


def test_offset_without_marker_is_first_section():
    text = HEADER + "## 2026-09-26 · x [P3]\n**Status:** open\n"
    assert text[first_section_offset(text):].startswith("## 2026-09-26")


def test_comment_that_is_not_block_start_stays_in_header():
    text = HEADER + "<!-- просто заметка -->\n\n## 2026-09-26 · x [P3]\n"
    assert text[first_section_offset(text):].startswith("## 2026-09-26")


def test_new_findings_land_outside_auto_block(tmp_path):
    f = tmp_path / "FINDINGS.md"
    f.write_text(HEADER + BLOCK, encoding="utf-8")
    append_analysis_findings_md(tmp_path, "demo", [{
        "dimension": "logic", "severity": "P2", "file": "a.py", "lines": "1",
        "description": "новая находка", "suggestion": "s"}], date="2026-09-28")
    txt = f.read_text(encoding="utf-8")
    begin = txt.index("<!-- deadline-lint:begin")
    end = txt.index("<!-- deadline-lint:end -->")
    new = txt.index("новая находка")
    assert not begin < new < end
    assert "## 2026-09-26 · deadline-lint" in txt[begin:end]
