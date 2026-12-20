import json
from patterns.extract import parse_removed_blocks, write_dataset, build_stats

DIFF = """commit abc
--- a/FINDINGS.md
+++ b/FINDINGS.md
@@
-## 2026-05-01 · Нет try/except в цикле [P2]
-**Контекст:** файл a/x.py:10 category=bug
-**Что:** одна итерация роняет весь цикл
-**Статус:** done
+## новая запись
"""


def test_parse_removed_blocks():
    blocks = parse_removed_blocks(DIFF)
    assert len(blocks) == 1
    assert "Нет try/except" in blocks[0]
    assert "одна итерация роняет" in blocks[0]


def test_write_dataset_roundtrip(tmp_path):
    findings = [{"project": "a", "file": "a/x.py", "line": 1, "severity": "P2",
                 "category": "bug", "description": "d", "suggestion": "s",
                 "model": "glm-5.2", "date": "2026-06-20"}]
    fixed = [{"source": "findings-git", "project": "a", "title": "t", "text": "txt"}]
    write_dataset(findings, fixed, build_stats(findings), tmp_path)
    assert len((tmp_path / "findings.jsonl").read_text(encoding="utf-8").splitlines()) == 1
    assert len((tmp_path / "fixed_corpus.jsonl").read_text(encoding="utf-8").splitlines()) == 1
    assert json.loads((tmp_path / "stats.json").read_text(encoding="utf-8"))["total"] == 1
