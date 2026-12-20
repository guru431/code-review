"""429/529 → RateLimited после одного короткого ретрая; 5xx — прежний backoff."""
import json
import urllib.error
import pytest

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


def _http_error(code, headers=None):
    return urllib.error.HTTPError("u", code, "err", headers or {}, None)


def _patch(monkeypatch, urlopen):
    monkeypatch.setattr(crm.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(crm.time, "sleep", lambda s: None)
    monkeypatch.setattr(crm, "load_key", lambda name: "test-key")
    monkeypatch.setattr(crm, "_log_ratelimit", lambda code, headers: None)
    # Отдельно фиксировать выбор подписки больше не нужно: его делает шлюз
    # (у роли два развёртывания на разных ключах), и клиент к /usage не ходит.


def test_429_retried_once_then_succeeds(monkeypatch):
    calls = {"n": 0}
    ok = {"choices": [{"message": {"content": "[]"}}]}

    def urlopen(req, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise _http_error(429)
        return _FakeResp(ok)

    _patch(monkeypatch, urlopen)
    out = crm.call_gateway({"role": "review"}, "sys", "user")
    assert calls["n"] == 2
    assert out["response"] == ok


def test_429_twice_raises_ratelimited(monkeypatch):
    calls = {"n": 0}

    def urlopen(req, timeout=None):
        calls["n"] += 1
        raise _http_error(429)

    _patch(monkeypatch, urlopen)
    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался RateLimited"
    except crm.RateLimited as e:
        assert e.code == 429
    assert calls["n"] == 2  # один короткий ретрай, дальше не долбим


def test_529_also_ratelimited(monkeypatch):
    def urlopen(req, timeout=None):
        raise _http_error(529)

    _patch(monkeypatch, urlopen)
    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался RateLimited"
    except crm.RateLimited as e:
        assert e.code == 529


def test_retry_after_header_parsed(monkeypatch):
    def urlopen(req, timeout=None):
        raise _http_error(429, {"Retry-After": "1800"})

    _patch(monkeypatch, urlopen)
    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался RateLimited"
    except crm.RateLimited as e:
        assert e.retry_after == 1800.0
        assert e.headers["retry-after"] == "1800"


def test_absolute_reset_header_converted_to_delay(monkeypatch):
    monkeypatch.setattr(crm.time, "time", lambda: 1_800_000_000.0)
    future = 1_800_000_600

    def urlopen(req, timeout=None):
        raise _http_error(429, {"x-ratelimit-reset": str(int(future))})

    _patch(monkeypatch, urlopen)
    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался RateLimited"
    except crm.RateLimited as e:
        assert e.retry_after == 600


@pytest.mark.parametrize("headers,delay", [({"retry-after": "86400"}, 86400),
                                          ({"x-ratelimit-reset-after": "600"}, 600),
                                          ({"x-ratelimit-reset": "1800000600"}, 600),
                                          ({"x-ratelimit-reset": "1800000600000"}, 600)])
def test_retry_delay_contract_preserves_relative_seconds_and_converts_epoch(monkeypatch, headers, delay):
    monkeypatch.setattr(crm.time, "time", lambda: 1_800_000_000.0)
    assert crm._parse_retry_after(headers) == delay


def test_missing_header_gives_none_retry_after(monkeypatch):
    def urlopen(req, timeout=None):
        raise _http_error(429)

    _patch(monkeypatch, urlopen)
    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался RateLimited"
    except crm.RateLimited as e:
        assert e.retry_after is None


def test_5xx_keeps_four_attempts(monkeypatch):
    calls = {"n": 0}

    def urlopen(req, timeout=None):
        calls["n"] += 1
        raise _http_error(503)

    _patch(monkeypatch, urlopen)
    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
        assert False, "ожидался HTTPError"
    except urllib.error.HTTPError as e:
        assert e.code == 503
    assert calls["n"] == 4


def test_ratelimit_headers_logged(monkeypatch, tmp_path):
    logged = []

    def urlopen(req, timeout=None):
        raise _http_error(429, {"Retry-After": "60"})

    monkeypatch.setattr(crm.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(crm.time, "sleep", lambda s: None)
    monkeypatch.setattr(crm, "load_key", lambda name: "test-key")
    monkeypatch.setattr(crm, "_log_ratelimit", lambda code, headers: logged.append((code, headers)))

    try:
        crm.call_gateway({"role": "review"}, "sys", "user")
    except crm.RateLimited:
        pass
    assert logged and logged[0][0] == 429
    assert logged[0][1]["retry-after"] == "60"
