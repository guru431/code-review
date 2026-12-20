import tempfile
from pathlib import Path

from panalysis import context
from panalysis.context import load_intent_context


def test_collects_claude_md_and_findings():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d) / "demo"
        proj.mkdir()
        (proj / "CLAUDE.md").write_text("Назначение проекта demo.", encoding="utf-8")
        (proj / "FINDINGS.md").write_text("## 2026-01-01 · old [P2]\nтекст", encoding="utf-8")
        ctx = load_intent_context(proj, "demo", vsc_root=Path(d))
        assert "Назначение проекта demo" in ctx
        assert "old" in ctx
        assert "CLAUDE.md" in ctx


def test_missing_files_dont_crash():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d) / "empty"
        proj.mkdir()
        ctx = load_intent_context(proj, "empty", vsc_root=Path(d))
        assert isinstance(ctx, str)


def test_total_cap_keeps_intent_first_and_freshest_wiki(monkeypatch):
    import os
    with tempfile.TemporaryDirectory() as d:
        vsc = Path(d)
        proj = vsc / "_demo"
        wiki = proj / "wiki" / "projects" / "demo"
        wiki.mkdir(parents=True)
        monkeypatch.setattr(context, "INTEGRATED", True)
        monkeypatch.setattr(context, "WIKI_PROJECTS", wiki.parent)
        (proj / "CLAUDE.md").write_text("замысел", encoding="utf-8")
        for i in range(5):
            page = wiki / f"page-{i:02d}.md"
            page.write_text(f"страница {i} " + "x" * 3000, encoding="utf-8")
            os.utime(page, (1_000_000 + i, 1_000_000 + i))
        ctx = load_intent_context(proj, "_demo", vsc_root=vsc, total_cap=10_000)
        assert len(ctx) <= 10_000
        assert ctx.index("замысел") < ctx.index("страница 4")
        assert "страница 2" in ctx and "страница 0 " not in ctx


def test_truncates_huge_files():
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d) / "big"
        proj.mkdir()
        (proj / "CLAUDE.md").write_text("x" * 50_000, encoding="utf-8")
        ctx = load_intent_context(proj, "big", vsc_root=Path(d), per_file_cap=2000)
        assert len(ctx) < 20_000



def test_standalone_intent_includes_readme_and_skips_external_wiki(tmp_path, monkeypatch):
    project = tmp_path / "sample"
    project.mkdir()
    (project / "README.md").write_text("Public goal", encoding="utf-8")
    wiki = tmp_path / "wiki" / "sample"
    wiki.mkdir(parents=True)
    (wiki / "note.md").write_text("Unrelated information", encoding="utf-8")
    monkeypatch.setattr(context, "INTEGRATED", False)
    monkeypatch.setattr(context, "WIKI_PROJECTS", wiki.parent)
    data = load_intent_context(project, "sample")
    assert "Public goal" in data
    assert "Unrelated information" not in data
