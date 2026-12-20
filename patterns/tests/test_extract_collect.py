import json
from datetime import datetime

from patterns.extract import collect, build_stats

NOW = datetime(2026, 6, 25)


def _f(project, desc, model="glm-5.2", cat="bug"):
    return {"project": project, "file": f"{project}/x.py", "line": 1, "severity": "P2",
            "category": cat, "description": desc, "suggestion": "s", "model": model, "date": "2026-06-20"}


def test_build_stats_counts():
    findings = [_f("a", "d1"), _f("a", "d2", model="kimi"), _f("b", "d1")]
    s = build_stats(findings)
    assert s["total"] == 3
    assert s["by_project"] == {"a": 2, "b": 1}
    assert s["by_model"] == {"glm-5.2": 2, "kimi": 1}


def _write(tmp_path, name, model, project, findings):
    log = {"alias": name, "spec": {"model": model}, "target": project,
           "timestamp": "2026-06-20T00:00:00", "parsed": {"findings": findings}}
    (tmp_path / f"multi-review_{name}_{project}_2026-06-20.log").write_text(
        json.dumps(log), encoding="utf-8")


def test_collect_exact_dedup_within_model(tmp_path):
    fnd = {"file": "a/x.py", "lines": "1", "severity": "P2", "category": "bug",
           "description": "одинаковый баг", "suggestion": "s"}
    _write(tmp_path, "glm52a", "glm-5.2", "a", [fnd])
    _write(tmp_path, "glm52b", "glm-5.2", "a", [fnd])
    _write(tmp_path, "kimi27", "kimi-k2.7-code", "a", [fnd])
    out = collect(tmp_path, since_days=3650, now=NOW)
    models = sorted(f["model"] for f in out)
    assert models == ["glm-5.2", "kimi-k2.7-code"]


def _cron_dump(raw, name, project, alias=None):
    data = {"project": project, "timestamp": "2026-06-20T00:00:00",
            "parsed": {"findings": [{"file": "x.py", "lines": "1", "severity": "P2",
                                     "category": "bug", "description": f"d {name}",
                                     "suggestion": "s"}]}}
    if alias:
        data["alias"] = alias
    (raw / name).write_text(json.dumps(data), encoding="utf-8")


def test_collect_skips_unanswered_dumps(tmp_path):
    raw = tmp_path / "code-review-cron_raw"
    raw.mkdir()
    _cron_dump(raw, "a_2026-06-20_p1of2.json", "a", "glmflash")
    _cron_dump(raw, "a_2026-06-20_p2of2.unanswered.json", "a", "glmflash")
    out = collect(tmp_path, since_days=60, now=NOW)
    assert [f["description"] for f in out] == ["d a_2026-06-20_p1of2.json"]


def test_alias_from_cron_name_uses_project_name(tmp_path):
    raw = tmp_path / "code-review-cron_raw"
    raw.mkdir()
    _cron_dump(raw, "foo-dspro_2026-06-20_p1of1.json", "foo-dspro")
    _cron_dump(raw, "bar-dspro_2026-06-20_p1of1.json", "bar")
    _cron_dump(raw, "my-kimi_bot_2026-06-20.json", "my-kimi_bot")
    got = {f["project"]: f["model"] for f in collect(tmp_path, since_days=60, now=NOW)}
    assert got == {"foo-dspro": "glm52", "bar": "dspro", "my-kimi_bot": "glm52"}


def test_collect_window(tmp_path):
    _write(tmp_path, "glm52", "glm-5.2", "a",
           [{"file": "a/x.py", "lines": "1", "severity": "P2", "category": "bug",
             "description": "d", "suggestion": "s"}])
    old = tmp_path / "multi-review_glm52_a_2020-01-01.log"
    old.write_text((tmp_path / "multi-review_glm52_a_2026-06-20.log").read_text(encoding="utf-8"),
                   encoding="utf-8")
    out = collect(tmp_path, since_days=60, now=NOW)
    assert all(f["date"] != "" for f in out)
    assert len(out) == 1
