from conftest import _load

cr = _load("code_review_cron", "code-review-cron.py")


def _degraded(summary):
    cr.ERROR_RATE_THRESHOLD = 0.5
    cr.MIN_ATTEMPTED = 3
    return cr.assess_degraded(summary)


def test_all_failed_is_degraded():
    summary = [(f"p{i}", {"error": "HTTPError: HTTP Error 500: Server Error"}) for i in range(5)]
    degraded, n_att, n_err, samples = _degraded(summary)
    assert degraded is True
    assert (n_att, n_err) == (5, 5)
    assert samples == ["HTTPError: HTTP Error 500: Server Error"]


def test_rate_limit_errors_not_degraded():
    summary = [(f"p{i}", {"error": "HTTP Error 429: Too Many Requests"}) for i in range(5)]
    degraded, n_att, n_err, _ = _degraded(summary)
    assert degraded is False
    assert (n_att, n_err) == (5, 0)


def test_below_threshold_not_degraded():
    summary = [("p0", {"error": "x"})] + [(f"p{i}", {"new": []}) for i in range(1, 5)]
    degraded, n_att, n_err, _ = _degraded(summary)
    assert degraded is False
    assert (n_att, n_err) == (5, 1)


def test_single_attempt_not_degraded():
    summary = [("only", {"error": "x"})]
    degraded, n_att, n_err, _ = _degraded(summary)
    assert degraded is False
    assert (n_att, n_err) == (1, 1)


def test_skipped_excluded_from_attempted():
    summary = [("s", {"skipped": True})] + [(f"p{i}", {"error": "e"}) for i in range(3)]
    degraded, n_att, n_err, _ = _degraded(summary)
    assert degraded is True
    assert (n_att, n_err) == (3, 3)
