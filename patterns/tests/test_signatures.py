from patterns.signatures import member_hashes, load_signatures, save_signatures, all_hashes


def _f(desc, file="a/x.py", cat="bug"):
    return {"file": file, "description": desc, "category": cat}


def test_member_hashes_dedup_and_stable():
    findings = [_f("bug at line 10"), _f("bug at line 999"), _f("other issue")]
    h = member_hashes([0, 1], findings)
    assert len(h) == 1
    assert member_hashes([0, 1, 2], findings) == member_hashes([2, 1, 0], findings)


def test_member_hashes_skips_invalid():
    findings = [_f("d")]
    assert member_hashes([0, 5, -1, "x"], findings) == member_hashes([0], findings)


def test_save_load_roundtrip(tmp_path):
    p = tmp_path / "sig.json"
    save_signatures(p, {"AP-001": ["a", "b"]})
    assert load_signatures(p) == {"AP-001": ["a", "b"]}
    assert load_signatures(tmp_path / "missing.json") == {}


def test_all_hashes_union():
    assert all_hashes({"AP-001": ["a", "b"]}, {"c1": ["b", "c"]}) == {"a", "b", "c"}
    assert all_hashes(None, {}) == set()
