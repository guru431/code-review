"""call_gateway: retry с backoff на transient 5xx (фикс #1 root).

429/529 больше не ретраятся по backoff — их политика в test_ratelimit.py.
"""
import json
import urllib.error

from conftest import _load

crm = _load("code_review_multi", "code-review-multi.py")


class _FakeResp:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._raw


def test_retries_then_succeeds(monkeypatch):
    calls = {"n": 0}
    ok = {"choices": [{"message": {"content": "[]"}}]}

    def fake_urlopen(req, timeout=None):
        calls["n"] += 1
        if calls["n"] < 3:  # первые две попытки — 503
            raise urllib.error.HTTPError("u", 503, "upstream", {}, None)
        return _FakeResp(ok)

    monkeypatch.setattr(crm.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(crm.time, "sleep", lambda s: None)
    monkeypatch.setattr(crm, "load_key", lambda name: "test-key")

    out = crm.call_gateway({"role": "review"}, "sys", "user")
    assert calls["n"] == 3  # 2 retry + успех
    assert out["response"] == ok


def test_gives_up_after_max_retries(monkeypatch):
    def always_503(req, timeout=None):
        raise urllib.error.HTTPError("u", 503, "upstream", {}, None)

    monkeypatch.setattr(crm.urllib.request, "urlopen", always_503)
    monkeypatch.setattr(crm.time, "sleep", lambda s: None)
    monkeypatch.setattr(crm, "load_key", lambda name: "test-key")

    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался HTTPError после исчерпания ретраев"
    except urllib.error.HTTPError as e:
        assert e.code == 503


def test_non_retryable_raises_immediately(monkeypatch):
    calls = {"n": 0}

    def always_400(req, timeout=None):
        calls["n"] += 1
        raise urllib.error.HTTPError("u", 400, "bad request", {}, None)

    monkeypatch.setattr(crm.urllib.request, "urlopen", always_400)
    monkeypatch.setattr(crm.time, "sleep", lambda s: None)
    monkeypatch.setattr(crm, "load_key", lambda name: "test-key")

    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался HTTPError"
    except urllib.error.HTTPError as e:
        assert e.code == 400
    assert calls["n"] == 1  # 4xx не ретраится
