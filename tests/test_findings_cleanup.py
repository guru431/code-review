import contextlib
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from conftest import _load

import crutils
from panalysis import routing

cr = _load("code_review_cron", "code-review-cron.py")

HEADER = "# Findings — demo\nПобочные находки.\n\n"


def _entry(title, status, extra=""):
    return (f"## 2026-09-20 · {title} [P3]\n**Context:** c\n**What:** w{extra}\n"
            f"**Proposal:** p\n**Status:** {status}\n\n")


def test_cleanup_deletes_done_and_archives_rejected(tmp_path):
    f = tmp_path / "FINDINGS.md"
    f.write_text(HEADER
                 + _entry("Открытая", "open")
                 + _entry("Сделано", "done")
                 + _entry("Заменено", "superseded")
                 + _entry("Отклонено", "wontfix — ложное срабатывание")
                 + _entry("Частично", "done частично, wontfix в остатке")
                 + _entry("Цитата в тексте", "open", " — цитирует `**Status:** wontfix`")
                 + _entry("Цитата строкой", "open", "\n```\n**Status:** done\n```"),
                 encoding="utf-8")

    assert crutils.cleanup_findings_md(tmp_path) == 4

    left = f.read_text(encoding="utf-8")
    assert left.startswith(HEADER)
    for kept in ("Открытая", "Цитата в тексте", "Цитата строкой"):
        assert kept in left
    for gone in ("Сделано", "Заменено", "Отклонено", "Частично"):
        assert gone not in left
    arch = (tmp_path / "FINDINGS-archive.md").read_text(encoding="utf-8")
    assert arch.startswith("# Findings archive — ")
    assert "Отклонено" in arch and "Частично" in arch
    assert "Сделано" not in arch and "Заменено" not in arch


def test_archive_entries_go_on_top_under_existing_header(tmp_path):
    arch = tmp_path / "FINDINGS-archive.md"
    arch.write_text("# Findings archive — demo\n\n## 2026-01-01 · Старая [P3]\n"
                    "**Status:** wontfix\n", encoding="utf-8")
    (tmp_path / "FINDINGS.md").write_text(HEADER + _entry("Открытая", "open")
                                          + _entry("Новая", "deferred"), encoding="utf-8")

    assert crutils.cleanup_findings_md(tmp_path) == 1

    text = arch.read_text(encoding="utf-8")
    assert text.count("# Findings archive") == 1
    assert text.index("Новая") < text.index("Старая")


def test_non_utf8_findings_is_never_rewritten(tmp_path):
    f = tmp_path / "FINDINGS.md"
    raw = (HEADER + _entry("Сделано", "done") + _entry("Открытая", "open")).encode("cp1251")
    f.write_bytes(raw)

    assert crutils.cleanup_findings_md(tmp_path) == 0
    assert crutils.remove_findings(f, ["Открытая"]) == []
    assert f.read_bytes() == raw


def test_remove_findings_keeps_fenced_heading_inside_its_entry(tmp_path):
    f = tmp_path / "FINDINGS.md"
    fenced = _entry("Открытая", "open", "\n```\n## 2026-01-01 · Сторож [P2]\nтекст\n```")
    f.write_text(HEADER + _entry("Сторож", "open") + fenced, encoding="utf-8")

    assert crutils.remove_findings(f, ["Сторож"]) == ["Сторож"]

    assert f.read_text(encoding="utf-8") == HEADER + fenced


def test_cleanup_preserves_open_entry_whitespace(tmp_path):
    f = tmp_path / "FINDINGS.md"
    open_entry = _entry("Открытая", "open", "\n```\na\n\n\nb\n```")
    f.write_bytes((HEADER + open_entry + _entry("Сделано", "done")).encode("utf-8"))

    assert crutils.cleanup_findings_md(tmp_path) == 1
    assert f.read_bytes() == (HEADER + open_entry).encode("utf-8")


@pytest.mark.parametrize("analysis_first", [False, True])
def test_findings_writers_preserve_both_updates(tmp_path, monkeypatch, analysis_first):
    file = tmp_path / "FINDINGS.md"
    initial = _entry("Ручная", "open")
    file.write_bytes((HEADER + initial).encode("utf-8"))
    attempted, release = Event(), Event()
    lock = crutils._state_rmw_lock
    write = crutils.atomic_write_text

    @contextlib.contextmanager
    def observe_lock(path, **kwargs):
        assert kwargs["required"]
        attempted.set()
        with lock(path, **kwargs):
            yield

    def hold_first_write(path, content):
        attempted.clear()
        release.set()
        assert attempted.wait(timeout=2), "second writer did not attempt the shared lock"
        write(path, content)

    monkeypatch.setattr(crutils, "_state_rmw_lock", observe_lock)
    first_module = routing if analysis_first else cr
    monkeypatch.setattr(first_module, "atomic_write_text", hold_first_write)
    rows = [{"file": "a.py", "description": "review result", "suggestion": "review fix", "category": "bug"}]
    findings = [{"file": "b.py", "description": "analysis result", "suggestion": "analysis fix", "dimension": "logic"}]
    writers = [(cr.append_findings_md, (tmp_path, "demo", rows)),
               (routing.append_analysis_findings_md, (tmp_path, "demo", findings, "2026-12-12"))]
    first, second = reversed(writers) if analysis_first else writers
    with ThreadPoolExecutor(max_workers=2) as pool:
        first_result = pool.submit(first[0], *first[1])
        assert release.wait(timeout=2)
        second_result = pool.submit(second[0], *second[1])
        assert first_result.result(timeout=2)
        assert second_result.result(timeout=2)
    text = file.read_text(encoding="utf-8")
    assert initial in text and "review result" in text and "analysis result" in text


def test_writer_timeout_never_updates_journal_or_seen(tmp_path, monkeypatch):
    @contextlib.contextmanager
    def blocked(path, **kwargs):
        assert kwargs["required"]
        raise TimeoutError("busy")
        yield

    monkeypatch.setattr(crutils, "_state_rmw_lock", blocked)
    finding = {"file": "a.py", "description": "new result", "suggestion": "fix", "severity": "P2"}
    seen = {}
    with pytest.raises(crutils.FindingsLockTimeout):
        cr.persist_part(tmp_path, "demo", [finding], seen, "findings")
    assert seen == {} and not (tmp_path / "FINDINGS.md").exists()


def test_append_findings_refuses_non_utf8_file(tmp_path):
    f = tmp_path / "FINDINGS.md"
    raw = (HEADER + _entry("Открытая", "open")).encode("cp1251")
    f.write_bytes(raw)
    finding = {"severity": "P2", "category": "bug", "file": "a.py", "lines": "1",
               "description": "новая находка", "suggestion": "починить"}

    with pytest.raises(UnicodeDecodeError):
        cr.append_findings_md(tmp_path, "demo", [finding])
    assert f.read_bytes() == raw
