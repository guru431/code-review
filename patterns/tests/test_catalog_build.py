import json

from patterns.catalog_build import (export_skill_catalog, parse_catalog,
                                    to_known_antipatterns)

SAMPLE = """# Catalog
## python
### AP-001 · Неизолированное исключение в цикле [python] [P2]
**Freq:** findings=7 projects=5 models=2 fixed=yes
**Status:** verified
**Symptom:** одна итерация роняет весь цикл;
продолжение симптома на второй строке.
**Detect:** for-цикл с I/O в теле без try/except.
**Avoid:** обернуть тело в try/except + continue.
**Example:** sample/load_table.py:359
**Links:** GUIDE.md

### AP-002 · Нет валидации даты [python] [P3]
**Freq:** findings=2 projects=1 models=1 fixed=no
**Status:** verified
**Symptom:** ValueError на кривой дате.
**Detect:** date(int(...)) без try/except.
**Avoid:** parse_date() с валидацией.
**Example:** sample/load_table.py:93
**Links:**
"""


def test_parse_multiline_and_freq():
    pats = parse_catalog(SAMPLE)
    assert len(pats) == 2
    a = pats[0]
    assert a["id"] == "AP-001" and a["platforms"] == ["python"] and a["severity"] == "P2"
    assert a["freq"] == {"findings": 7, "projects": 5, "models": 2, "fixed": True}
    assert "второй строке" in a["symptom"]
    assert a["examples"] == ["sample/load_table.py:359"]
    assert pats[1]["links"] == [] and pats[1]["freq"]["fixed"] is False


def test_freq_from_candidate_line_with_unknown_models():
    md = SAMPLE.replace("findings=2 projects=1 models=1 fixed=no",
                        "findings=4 projects=3 models=? fixed=no")
    assert parse_catalog(md)[1]["freq"] == {"findings": 4, "projects": 3,
                                            "models": 0, "fixed": False}


def test_skill_catalog_export(tmp_path):
    pats = parse_catalog(SAMPLE)
    dest = tmp_path / "catalog.json"
    assert export_skill_catalog(pats, dest) is True
    out = json.loads(dest.read_text(encoding="utf-8"))
    assert [p["id"] for p in out["patterns"]] == ["AP-001", "AP-002"]
    assert all("examples" not in p for p in out["patterns"])
    assert out["patterns"][0]["detect"] and out["patterns"][0]["links"] == ["GUIDE.md"]
    assert pats[0]["examples"] == ["sample/load_table.py:359"]


def test_skill_catalog_export_noop_without_skill(tmp_path):
    assert export_skill_catalog(parse_catalog(SAMPLE), tmp_path / "nope" / "catalog.json") is False


def test_skill_catalog_requires_explicit_destination(tmp_path, monkeypatch):
    from patterns import catalog_build
    monkeypatch.setattr(catalog_build, "SKILL_CATALOG", None)
    assert not export_skill_catalog(parse_catalog(SAMPLE))
    dest = tmp_path / "catalog.json"
    monkeypatch.setattr(catalog_build, "SKILL_CATALOG", dest)
    assert export_skill_catalog(parse_catalog(SAMPLE))
    assert dest.is_file()


def test_ranking_and_budget():
    pats = parse_catalog(SAMPLE)
    out = to_known_antipatterns(pats, budget=1500)
    assert out.index("AP-001") < out.index("AP-002")
    assert "check for evidence" in out.lower()
    assert len(out) <= 1500


def test_missing_status_is_only_trusted_in_embedded_legacy_catalogs(monkeypatch):
    from patterns import catalog_build
    legacy = SAMPLE.replace("**Status:** verified\n", "")
    monkeypatch.setattr(catalog_build, "INTEGRATED", False)
    assert to_known_antipatterns(parse_catalog(legacy)) == ""
    monkeypatch.setattr(catalog_build, "INTEGRATED", True)
    assert "AP-001" in to_known_antipatterns(parse_catalog(legacy))
