import json

from patterns import catalog_build
from patterns.autopromote import gate_violations


def test_first_build_seeds_a_working_copy_and_filters_hypotheses(tmp_path, monkeypatch):
    target = tmp_path / "work"
    monkeypatch.setattr(catalog_build, "PATTERNS_DIR", target)
    monkeypatch.setattr(catalog_build, "INTEGRATED", False)
    monkeypatch.setattr(catalog_build, "SKILL_CATALOG", None)
    assert catalog_build.main([]) == 0
    catalog = target / "CATALOG.md"
    contents = catalog.read_text(encoding="utf-8")
    assert contents == catalog_build.SEED.read_text(encoding="utf-8")
    assert gate_violations(contents) == []
    records = json.loads((target / "catalog.json").read_text(encoding="utf-8"))["patterns"]
    assert [p["status"] for p in records] == ["verified", "hypothesis"]
    checklist = (target / "known-antipatterns.md").read_text(encoding="utf-8")
    assert records[0]["id"] in checklist and records[1]["id"] not in checklist
    edited = contents.replace("Truncating", "Overwriting")
    catalog.write_text(edited, encoding="utf-8")
    assert catalog_build.main([]) == 0
    assert catalog.read_text(encoding="utf-8") == edited
    assert "Overwriting" in (target / "known-antipatterns.md").read_text(encoding="utf-8")
