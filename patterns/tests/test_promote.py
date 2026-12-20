from patterns.catalog_build import parse_catalog
from patterns.promote import next_ap_id, append_pattern, remove_candidate, record_signature
from patterns import signatures as sig

BLOCK = ("### AP-999 · Тестовый паттерн [python] [P2]\n"
         "**Freq:** findings=3 projects=2 models=2 fixed=no\n"
         "**Symptom:** s.\n**Detect:** d.\n**Avoid:** a.\n**Example:** x.py:1\n**Links:**")

CAT = ("# Catalog\n## python\n### AP-001 · X [python] [P2]\n"
       "**Freq:** findings=3 projects=2 models=2 fixed=no\n"
       "**Symptom:** s\n**Detect:** d\n**Avoid:** a\n**Example:** x\n**Links:**\n")


def test_next_ap_id():
    assert next_ap_id("### AP-001 ...\n### AP-034 ...") == "AP-035"
    assert next_ap_id("нет id") == "AP-001"


def test_append_pattern_parses(tmp_path):
    cat = tmp_path / "CATALOG.md"
    cat.write_text(CAT, encoding="utf-8")
    append_pattern(cat, BLOCK)
    pats = parse_catalog(cat.read_text(encoding="utf-8"))
    assert len(pats) == 2 and any(p["id"] == "AP-999" for p in pats)


def test_append_pattern_into_section(tmp_path):
    cat = tmp_path / "CATALOG.md"
    cat.write_text(CAT + "\n## bash\n", encoding="utf-8")
    append_pattern(cat, BLOCK, section="python")
    txt = cat.read_text(encoding="utf-8")
    assert txt.index("### AP-999") < txt.index("## bash")
    append_pattern(cat, BLOCK.replace("AP-999", "AP-998"), section="config")
    txt = cat.read_text(encoding="utf-8")
    assert txt.index("## config") < txt.index("### AP-998")
    assert len(parse_catalog(txt)) == 3


def test_remove_candidate_last_becomes_empty(tmp_path):
    c = tmp_path / "CANDIDATES.md"
    c.write_text("# Anti-Pattern Candidates\n\n- **Foo** [python] [P3] — x\n", encoding="utf-8")
    assert remove_candidate(c, "Foo") is True
    txt = c.read_text(encoding="utf-8")
    assert "_Empty._" in txt and "**Foo**" not in txt


def test_remove_candidate_leaves_other_lines_with_title(tmp_path):
    c = tmp_path / "CANDIDATES.md"
    c.write_text("# Anti-Pattern Candidates\n\n"
                 "- **Foo** [python] [P3] — x\n"
                 "- **Bar** [python] [P3] — похоже на **Foo**, но не то\n", encoding="utf-8")
    assert remove_candidate(c, "Foo") is True
    txt = c.read_text(encoding="utf-8")
    assert "- **Bar**" in txt and "- **Foo** [python]" not in txt


def test_record_signature_moves_hashes(tmp_path):
    catp, candp = tmp_path / "cat.json", tmp_path / "cand.json"
    sig.save_signatures(catp, {})
    sig.save_signatures(candp, {"Foo": ["h1", "h2"]})
    record_signature("AP-050", "Foo", catp, candp)
    assert sig.load_signatures(catp) == {"AP-050": ["h1", "h2"]}
    assert sig.load_signatures(candp) == {}
