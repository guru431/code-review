"""A single bounded HTTP hop for a chat completion, replaceable by offline fixtures."""
import time
import urllib.request
from urllib.parse import urlsplit

MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


urlopen = urllib.request.build_opener(NoRedirect()).open


def endpoint(url):
    dest = urlsplit(url)
    local = dest.hostname in {"localhost", "127.0.0.1", "::1"}
    if (not dest.hostname or dest.username is not None or dest.port == 0
            or dest.netloc.endswith(":") or any(c in url for c in "?#\\")
            or any(ord(c) < 33 or ord(c) == 127 for c in url)
            or not (dest.scheme == "https" or (dest.scheme == "http" and local))):
        raise ValueError("Set CODE_REVIEW_BASE_URL to an HTTPS API root or a loopback HTTP URL")
    return url


def send(request, timeout, deadline):
    if deadline is not None:
        timeout = min(timeout, max(1.0, deadline - time.time()))
    with urlopen(request, timeout=timeout) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ValueError("Model response exceeds the size limit")
    return payload.decode("utf-8")
