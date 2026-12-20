"""crutils.atomic_write_text: ретрай os.replace, пока цель держит другой процесс."""
import pytest

import crutils


def _flaky_replace(monkeypatch, fails):
    real = crutils.os.replace
    calls = {"n": 0}

    def replace(src, dst):
        calls["n"] += 1
        if calls["n"] <= fails:
            raise PermissionError(13, "Access is denied")
        return real(src, dst)

    monkeypatch.setattr(crutils.os, "replace", replace)
    monkeypatch.setattr(crutils.time, "sleep", lambda _s: None)
    return calls


def test_replace_retried_on_permission_error(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    calls = _flaky_replace(monkeypatch, fails=2)
    crutils.atomic_write_text(target, "new")
    assert target.read_text(encoding="utf-8") == "new"
    assert calls["n"] == 3


def test_replace_gives_up_and_leaves_no_tmp(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    calls = _flaky_replace(monkeypatch, fails=100)
    with pytest.raises(PermissionError):
        crutils.atomic_write_text(target, "new")
    assert calls["n"] == crutils._REPLACE_ATTEMPTS
    assert target.read_text(encoding="utf-8") == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]
