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
ru = False


def tr(english, russian):
    return russian if ru else english


def diagnostic(message):
    if not ru:
        return message
    translations = {
        "Preview changed. Run --dry-run again.": "Входные данные изменились. Повторите --dry-run.",
        "Invalid preview ID": "Неверный идентификатор просмотра",
        "Duplicate JSON key": "Повтор ключа JSON",
        "Unknown directory": "Каталог не найден",
        "Cannot resume after an input change": "Выборка изменилась. Начните новый просмотр.",
        "No approved write scope": "Нет разрешённых изменений журналов",
        "Plan changed, preview again": "План изменился. Повторите просмотр.",
        "Journal changed since preview": "Журнал изменился после просмотра",
        "Unavailable or excluded document": "Документ недоступен или исключён",
        "Unavailable or excluded test": "Тест недоступен или исключён",
        "Write permission changed": "Разрешение на запись изменилось",
        "Invalid run ID": "Неверный идентификатор запуска",
        "Invalid checkpoint": "Повреждена контрольная точка",
        "Restore it or select a fresh --home.": "Восстановите файл или выберите новый --home.",
        "Registry requires a projects object": "В реестре требуется объект projects",
        "requires a boolean": "требует true или false",
        "requires a list of relative paths": "требует список относительных путей",
        "Invalid response envelope": "Неверная структура ответа",
        "State lock unavailable for": "Не удалось получить блокировку",
    }
    for source, target in translations.items():
        message = message.replace(source, target)
    return message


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


def strict_json(text):
    """Reject ambiguous objects and non-JSON numbers before conversion to dict."""
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON key: {key!r}")
            obj[key] = value
        return obj

    def invalid(_):
        raise ValueError("Non-finite JSON number")

    obj = json.loads(text, object_pairs_hook=unique, parse_constant=invalid)
    json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return obj


def read_projects(path=None, *, optional=False):
    path = path or REGISTRY
    try:
        data = strict_json(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        if optional and not os.getenv("CODE_REVIEW_REGISTRY") and not INTEGRATED:
            return {}
        raise
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, dict):
        raise ValueError("Registry requires a projects object")
    for name, meta in projects.items():
        if not name.strip() or not isinstance(meta, dict):
            raise ValueError(f"Invalid registry entry: {name!r}")
        if not isinstance(meta.get("path"), str) or not meta["path"].strip():
            raise ValueError(f"Missing path for {name}")
        for key in ("analysis_sunset", "allow_patterns"):
            if key in meta and type(meta[key]) is not bool:
                raise ValueError(f"{name}.{key} requires a boolean")
        rules = meta.get("review_exclude", [])
        if not isinstance(rules, list) or any(
                not isinstance(r, str) or not r.strip("/\\ ").strip()
                or Path(r).drive or ".." in r.replace("\\", "/").split("/") for r in rules):
            raise ValueError(f"{name}.review_exclude requires a list of relative paths")
        if meta.get("review_output", "artifact") not in ("artifact", "findings"):
            raise ValueError(f"Invalid review_output for {name}")
    return projects


def knowledge_allowed(project: str) -> bool:
    meta = read_projects().get(project, {})
    return meta.get("allow_patterns") is True and meta.get("privacy") != "private"


def git_env():
    return {k: v for k, v in os.environ.items()
            if k.upper() not in {"GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR",
                                 "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                                 "GIT_PREFIX", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES"}}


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
    try:
        choice = reply["response"]["choices"][0]
        content = choice["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError("Invalid response envelope") from exc
    if choice.get("finish_reason") != "stop" or not isinstance(content, str):
        raise ValueError("Incomplete model response")
    return content


def findings_header(project: str) -> str:
    return (f"# Findings — {project}\n"
            "Side observations, `open` only. Review monthly. Stale >90 days → alert.\n"
            "Newest first. Done entries are deleted (the trail is in `git log`); "
            "rejected ones move to [FINDINGS-archive.md](FINDINGS-archive.md).\n\n")


def ideas_header(project: str) -> str:
    return (f"# Ideas — {project}\n"
            "Feature proposals, `proposed` only — bugs go to [FINDINGS.md](FINDINGS.md). "
            "Review monthly. Stale >90 days → alert.\n"
            "Newest first. Shipped entries are deleted (the trail is in `git log`); "
            "rejected ones move to [IDEAS-archive.md](IDEAS-archive.md).\n\n")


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
