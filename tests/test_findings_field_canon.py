import re
import sys
from pathlib import Path

import pytest

CR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CR))

from crutils import existing_finding_hashes, finding_hash  # noqa: E402

RU_FIELDS = ("**Контекст:**", "**Что:**", "**Предложение:**", "**Статус:**", "**Боль:**")

GENERATORS = [
    CR / "code-review-cron.py",
    CR / "panalysis" / "routing.py",
]


@pytest.mark.parametrize("path", GENERATORS, ids=lambda p: p.name)
def test_generators_emit_english_field_names(path):
    src = path.read_text(encoding="utf-8")
    emitted = re.findall(r'f"\*\*([^*:]+):\*\*', src)
    ru = sorted({e for e in emitted if any(ord(c) > 127 for c in e)})
    assert not ru, f"{path.name} пишет русские имена полей: {ru}"


@pytest.mark.parametrize("path", GENERATORS, ids=lambda p: p.name)
def test_generators_emit_the_canonical_status_line(path):
    src = path.read_text(encoding="utf-8")
    assert '**Status:**' in src, f"{path.name} не пишет **Status:**"


@pytest.mark.parametrize("fields", [
    ("Контекст", "Что"),
    ("Context", "What"),
])
def test_dedup_reads_both_styles(tmp_path, fields):
    ctx, what = fields
    f = tmp_path / "FINDINGS.md"
    f.write_text(
        "# Findings — demo\n\n"
        f"## 2026-09-06 · code-review: boom [P2]\n"
        f"**{ctx}:** auto-cron, file a.py:10, category=bug\n"
        f"**{what}:** одна итерация роняет весь цикл\n"
        f"**Status:** open\n\n",
        encoding="utf-8")
    hashes = existing_finding_hashes(f)
    expected = finding_hash({"file": "a.py",
                             "description": "одна итерация роняет весь цикл",
                             "category": "bug"})
    assert expected in hashes


def test_mixed_styles_in_one_file_are_both_seen(tmp_path):
    f = tmp_path / "FINDINGS.md"
    f.write_text(
        "# Findings — demo\n\n"
        "## 2026-09-06 · new [P2]\n"
        "**Context:** auto-cron, file new.py:1, category=bug\n"
        "**What:** новая находка\n**Status:** open\n\n"
        "## 2026-08-01 · old [P2]\n"
        "**Контекст:** auto-cron, файл old.py:1, category=bug\n"
        "**Что:** старая находка\n**Статус:** open\n\n",
        encoding="utf-8")
    hashes = existing_finding_hashes(f)
    assert finding_hash({"file": "new.py", "description": "новая находка",
                         "category": "bug"}) in hashes
    assert finding_hash({"file": "old.py", "description": "старая находка",
                         "category": "bug"}) in hashes
