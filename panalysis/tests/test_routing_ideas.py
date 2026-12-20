import tempfile
from pathlib import Path

from panalysis.routing import append_ideas_md


def test_creates_ideas_with_header_and_entry():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d)
        feats = [{"dimension": "feature", "description": "экспорт CSV",
                  "suggestion": "кнопка экспорта", "pain": "копируют вручную",
                  "file": "-", "lines": "-"}]
        append_ideas_md(proj, "demo", feats, date="2026-05-31")
        txt = (proj / "IDEAS.md").read_text(encoding="utf-8")
        assert txt.startswith("# Ideas — demo")
        assert "экспорт CSV" in txt
        assert "**Status:** proposed" in txt
        assert "копируют вручную" in txt


def test_prepends_new_entries():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d)
        append_ideas_md(proj, "demo", [{"dimension": "feature", "description": "первая",
                        "suggestion": "s", "pain": "p", "file": "-", "lines": "-"}], date="2026-05-30")
        append_ideas_md(proj, "demo", [{"dimension": "feature", "description": "вторая",
                        "suggestion": "s", "pain": "p", "file": "-", "lines": "-"}], date="2026-05-31")
        txt = (proj / "IDEAS.md").read_text(encoding="utf-8")
        assert txt.index("вторая") < txt.index("первая")
