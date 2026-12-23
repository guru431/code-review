import json
import pytest
from patterns.extract import parse_log, normalize_target, parse_line


def test_normalize_target(tmp_path, monkeypatch):
    from patterns import extract
    monkeypatch.setattr(extract, "PROJECTS_ROOT", tmp_path)
    monkeypatch.setattr(extract, "registered_projects",
                        lambda: {f"site-{n}": tmp_path / "site" / n for n in ("one", "two", "three")})
    monkeypatch.setattr(extract, "nested_projects", extract.nested_projects.__wrapped__)
    assert normalize_target("example-part1of3") == "example"
    assert normalize_target("tools/helpers-part1of2") == "tools"
    assert normalize_target("sample") == "sample"
    assert normalize_target("_tmp_ignore_root") == ""
    assert normalize_target("tools\\helpers-part1of2") == "tools"
    assert normalize_target("site/one/assets-part1of3") == "site/one"
    assert normalize_target("site/two-part1of3") == "site/two"
    assert normalize_target("site-three") == "site/three"


@pytest.mark.parametrize("target", ["d:/demo/foo", "D:\\demo\\foo", "/srv/foo", "a/../subdir",
                                    "\\\\server\\share\\foo", "C:foo", None, {}])
def test_absolute_or_invalid_targets_are_skipped(tmp_path, target):
    assert normalize_target(target) == ""
    p = tmp_path / "review.json"
    p.write_text(json.dumps({"target": target, "parsed": {"findings": [{"description": "d"}]}}), encoding="utf-8")
    assert parse_log(p) == []


def test_parse_line():
    assert parse_line("93-96") == 93
    assert parse_line("42") == 42
    assert parse_line("нет") is None


def test_parse_log_extracts(tmp_path):
    log = {"alias": "kimi27", "spec": {"model": "kimi-k2.7-code"}, "target": "sample",
           "timestamp": "2026-06-25T18:09:14",
           "parsed": {"findings": [{"file": "sample/load_table.py", "lines": "93-96",
                      "severity": "P2", "category": "bug", "description": "d", "suggestion": "s"}]}}
    p = tmp_path / "multi-review_kimi27_sample_2026-06-25.log"
    p.write_text(json.dumps(log), encoding="utf-8")
    out = parse_log(p)
    assert len(out) == 1
    f = out[0]
    assert (f["project"], f["file"], f["line"], f["model"], f["date"]) == \
           ("sample", "sample/load_table.py", 93, "kimi-k2.7-code", "2026-06-25")


def test_parse_log_tolerates_null(tmp_path):
    p = tmp_path / "multi-review_glm52_x_2026-06-18.log"
    p.write_text(json.dumps({"target": "x", "parsed": None}), encoding="utf-8")
    assert parse_log(p) == []


def test_platform_of():
    from patterns.extract import platform_of
    assert platform_of("a/x.py") == "python"
    assert platform_of("b.ps1") == "powershell"
    assert platform_of("dir/run.cmd") == "powershell"
    assert platform_of("c.sh") == "bash"
    assert platform_of("ui/App.tsx") == "js-ts"
    assert platform_of("page.html") == "js-ts"
    assert platform_of("conf.yml") == "config"
    assert platform_of("weird.xyz") == "unknown"
    assert platform_of("") == "unknown"
