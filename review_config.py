"""Standalone defaults. The host application supplies its own adapter when embedded."""

import importlib
import json
import os
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path

INTEGRATED = False
PROJECTS_ROOT = Path.cwd()
HOME = Path(os.environ.get("CODE_REVIEW_HOME") or Path(__file__).resolve().parent / ".code-review").expanduser().resolve()
STATE_DIR = HOME
REGISTRY = Path(os.environ.get("CODE_REVIEW_REGISTRY") or HOME / "projects.json").resolve()
WIKI_PROJECTS = HOME / "wiki"
PATTERNS_DIR = HOME / "patterns"
FEEDBACK_DIR = SKILL_CATALOG = None
WEEKLY_TASK = SCHEDULE_TIMEZONE = None
MAX_MONTHLY_PCT = MAX_WEEKLY_PCT = 100.0
MODEL = "default"
MODELS = {MODEL: {"role": os.environ.get("CODE_REVIEW_MODEL", "").strip(), "channel": "gateway"}}
PROVIDER_MAP = {MODEL: (MODEL, "review", "", "")}
GATEWAY_BASE_URL = os.environ.get("CODE_REVIEW_BASE_URL", "").strip().rstrip("/")
EXTRA_EXCLUDES = set()
LOCK_ENV = "CODE_REVIEW_FINDINGS_LOCK"


def load_key(name: str) -> str:
    # No implicit endpoint, no provider fallback and no credentials in project files.
    from urllib.parse import urlsplit

    dest = urlsplit(GATEWAY_BASE_URL)
    local = dest.hostname in {"localhost", "127.0.0.1", "::1"}
    if (not dest.hostname or dest.username is not None or dest.query or dest.fragment
            or not (dest.scheme == "https" or (dest.scheme == "http" and local))):
        raise ValueError("Set CODE_REVIEW_BASE_URL to an HTTPS API root or a loopback HTTP URL")
    if not MODELS[MODEL]["role"]:
        raise ValueError("Set CODE_REVIEW_MODEL to the model identifier served at your API root")
    return os.environ.get("CODE_REVIEW_API_KEY", "")


def usage_percent(provider: str) -> dict[str, float]:
    # A scheduler may provide quota readings alongside the percentage thresholds.
    import math

    readings = {}
    for period in ("weekly", "monthly"):
        value = os.environ.get(f"CODE_REVIEW_USED_{period.upper()}_PCT")
        if value is not None:
            pct = float(value)
            if not math.isfinite(pct) or pct < 0:
                raise ValueError("Invalid quota reading")
            readings[period] = pct
    return readings


def notify(message: str) -> bool:
    print(message, file=sys.stderr)
    return True


def knowledge_allowed(project: str) -> bool:
    try:
        meta = json.loads(REGISTRY.read_text(encoding="utf-8"))["projects"][project]
        return meta.get("allow_patterns") is True and meta.get("privacy") != "private"
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return False


def extract_first_json_object(text: str) -> str | None:
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text or ""):
        try:
            _, end = decoder.raw_decode(text, match.start())
            return text[match.start():end]
        except ValueError:
            continue
    return None


def llm_call(prompt: str, timeout: int = 600) -> str | None:
    review = importlib.import_module("code-review-multi")
    reply = review.call_gateway(MODELS[MODEL], "Return the requested JSON object.", prompt,
                                timeout=timeout)
    return reply["response"]["choices"][0]["message"]["content"]


def findings_header(project: str) -> str:
    return f"# Findings — {project}\nOpen findings, newest first.\n\n"


def ideas_header(project: str) -> str:
    return f"# Ideas — {project}\nProposed changes, newest first.\n\n"


@contextmanager
def _state_rmw_lock(path: Path, wait: float = 5.0, stale: float = 60.0, *, required=False):
    """Keep a stable inode. Closing the handle releases the OS lock even on failure."""
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + wait
    with path.with_name(path.name + ".lock").open("a+b") as handle:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"State lock unavailable for {path.name}") from exc
                time.sleep(0.05)
        yield


def mask_outbound(text: str) -> str:
    from crutils import mask_secrets
    return mask_secrets(text)
