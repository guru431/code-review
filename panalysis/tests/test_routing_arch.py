import tempfile
from pathlib import Path

from panalysis.routing import write_architecture_audit


def test_writes_wiki_page_with_frontmatter():
    with tempfile.TemporaryDirectory() as d:
        wiki_root = Path(d)
        arch = [{"dimension": "architecture", "description": "cron-скрипты разрослись",
                 "suggestion": "вынести общий харнес", "file": "-", "lines": "-"}]
        path = write_architecture_audit(wiki_root, "demo", arch,
                                        summary="общая оценка", date="2026-05-31")
        assert path.exists()
        txt = path.read_text(encoding="utf-8")
        assert txt.startswith("---")
        assert "architecture-audit" in path.name
        assert "cron-скрипты разрослись" in txt
        assert "общая оценка" in txt


def _arch(desc):
    return [{"dimension": "architecture", "description": desc, "suggestion": "s"}]


def test_page_uses_normalized_wiki_name():
    with tempfile.TemporaryDirectory() as d:
        path = write_architecture_audit(Path(d), "_demo", _arch("a"), summary="",
                                        date="2026-05-31")
        assert path.parent.name == "demo"
        assert not (Path(d) / "_demo").exists()
        assert "[[projects/demo/index]]" in path.read_text(encoding="utf-8")


def test_second_run_same_day_appends_instead_of_overwriting():
    with tempfile.TemporaryDirectory() as d:
        write_architecture_audit(Path(d), "demo", _arch("первая находка"), summary="",
                                 date="2026-05-31")
        path = write_architecture_audit(Path(d), "demo", _arch("вторая находка"),
                                        summary="", date="2026-05-31")
        txt = path.read_text(encoding="utf-8")
        assert "первая находка" in txt and "вторая находка" in txt
        assert txt.count("---\ntitle:") == 1


def test_no_arch_findings_returns_none():
    with tempfile.TemporaryDirectory() as d:
        assert write_architecture_audit(Path(d), "demo", [], summary="", date="2026-05-31") is None



def test_wiki_name_must_stay_in_reports_directory(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        write_architecture_audit(tmp_path / "wiki", "../other", _arch("test"),
                                 summary="", date="2026-05-31")
    assert not (tmp_path / "other").exists()
