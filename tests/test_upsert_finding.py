"""Findings lifecycle and cross-process locking."""
import sys
from pathlib import Path

CR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CR))

from crutils import findings_header, open_finding_titles, upsert_finding  # noqa: E402

TITLE = "A background service is unavailable"


def _upsert(path: Path, title: str = TITLE, **kw) -> str:
    return upsert_finding(path, "demo", title, "P1", "ctx", "what", "proposal",
                          today="2026-10-01", **kw)


def test_missing_file_gets_the_canonical_header(tmp_path):
    f = tmp_path / "FINDINGS.md"
    assert _upsert(f) == "created"
    text = f.read_text(encoding="utf-8")
    assert text.startswith(findings_header("demo"))
    assert f"## 2026-10-01 · {TITLE} [P1]\n**Context:** ctx\n" in text
    assert "**Status:** open\n" in text


def test_title_quoted_in_another_entry_does_not_mute_the_new_one(tmp_path):
    """Чужая запись цитирует заголовок в теле — это не «уже открыта»."""
    f = tmp_path / "FINDINGS.md"
    f.write_text(findings_header("demo")
                 + "## 2026-09-29 · code-review: чужая находка [P3]\n"
                 + f"**Evidence:** `## 2026-09-01 · {TITLE} [P1]` и \"{TITLE}\"\n"
                 + "**Status:** open\n\n", encoding="utf-8")
    assert _upsert(f) == "created"
    text = f.read_text(encoding="utf-8")
    assert text.index(f"## 2026-10-01 · {TITLE}") < text.index("чужая находка")
    assert _upsert(f) == "open"                          # а настоящий дубль — нет
    assert f.read_text(encoding="utf-8") == text


def test_heading_inside_a_code_fence_is_not_an_entry(tmp_path):
    """`## дата · заголовок` внутри ```-блока — пример в записи, а не запись.

    Его нельзя принять ни за открытую находку (дедуп заглушил бы настоящую),
    ни за начало записей (вставка легла бы внутрь чужого блока).
    """
    f = tmp_path / "FINDINGS.md"
    foreign = ("## 2026-09-29 · Чужая запись с примером [P3]\n"
               "**What:** так выглядит запись сторожа:\n"
               f"```\n## 2026-09-01 · {TITLE} [P1]\n**Status:** open\n```\n"
               "**Status:** open\n\n")
    f.write_text(findings_header("demo") + foreign, encoding="utf-8")
    assert open_finding_titles(f.read_text(encoding="utf-8")) == {"Чужая запись с примером"}
    assert _upsert(f) == "created"
    text = f.read_text(encoding="utf-8")
    assert text.endswith(foreign), "чужая запись с fence осталась целой"
    assert text.index(f"## 2026-10-01 · {TITLE}") < text.index("Чужая запись")


def test_closed_entry_does_not_block_a_new_one(tmp_path):
    f = tmp_path / "FINDINGS.md"
    f.write_text(findings_header("demo")
                 + f"## 2026-09-01 · {TITLE} [P1]\n**Status:** done\n\n", encoding="utf-8")
    assert _upsert(f) == "created"


def test_addendum_goes_into_the_open_entry_before_its_status(tmp_path):
    f = tmp_path / "FINDINGS.md"
    other = "## 2026-09-19 · Чужая [P3]\n**Status:** open\n"
    f.write_text(findings_header("demo")
                 + f"## 2026-09-20 · {TITLE} [P1]\n**What:** было\n**Status:** open\n\n"
                 + other, encoding="utf-8")
    assert _upsert(f, addendum="**Дополнение:** стало\n") == "appended"
    text = f.read_text(encoding="utf-8")
    assert text.count(TITLE) == 1
    assert text.index("**Дополнение:** стало") < text.index("**Status:** open")
    assert text.endswith(other)


def test_auto_block_marker_stays_above_the_new_entry(tmp_path):
    """Вставка — по first_section_offset: не между маркером авто-блока и его записью."""
    f = tmp_path / "FINDINGS.md"
    block = ("<!-- deadline-lint:begin -->\n## 2026-09-26 · deadline-lint [P2]\n"
             "**Status:** open\n<!-- deadline-lint:end -->\n")
    f.write_text(findings_header("demo") + block, encoding="utf-8")
    assert _upsert(f) == "created"
    text = f.read_text(encoding="utf-8")
    assert text.index(TITLE) < text.index("deadline-lint:begin")
    assert text.endswith(block)


def test_non_utf8_file_is_left_alone(tmp_path):
    f = tmp_path / "FINDINGS.md"
    raw = "# Findings — demo\n".encode("utf-8") + b"\xcf\xf0\xe8\n"
    f.write_bytes(raw)
    assert _upsert(f) == "skipped"
    assert f.read_bytes() == raw


def test_a_finding_is_read_and_written_under_one_lock(tmp_path, monkeypatch):
    """Чтение, дедуп, вставка, замена — без лока на весь цикл два писателя могли
    оба прочитать FINDINGS.md до замены, и одна находка терялась. Лок держится и на чтении, и на записи, и после
    вызова ОС-блокировка освобождена (файл остаётся для следующего писателя)."""
    import os
    import crutils
    lock = tmp_path / "state" / ".findings.lock"
    monkeypatch.setenv("CODE_REVIEW_FINDINGS_LOCK", str(lock))
    held = []
    for name in ("read_for_rewrite", "atomic_write_text"):
        def spy(*a, _real=getattr(crutils, name), **k):
            held.append(lock.exists())
            return _real(*a, **k)
        monkeypatch.setattr(crutils, name, spy)

    f = tmp_path / "FINDINGS.md"
    assert _upsert(f) == "created"
    assert _upsert(f, title="вторая") == "created"
    assert crutils.remove_findings(f, [TITLE]) == [TITLE]
    assert held and all(held), held
    with lock.open("r+b") as stream:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
