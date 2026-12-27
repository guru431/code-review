"""Input validation and Git environment shared by standalone and embedded review."""

from review_runtime import current
import json
import fnmatch
import os
import posixpath
import re
import subprocess
from pathlib import Path, PureWindowsPath


def tr(english, russian):
    import review_config as config

    return russian if getattr(current(), "ru", config.INTEGRATED) else english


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


def unwrap_json_fence(text: str) -> str:
    """Accept a single Markdown fence around a complete model reply."""
    if not isinstance(text, str):
        raise TypeError("Model reply must be text")
    text = text.strip()
    fence = re.fullmatch(r"```(?:json)?\s*\n(.*?)\n```", text, re.DOTALL)
    return fence[1].strip() if fence else text


def read_projects(path=None, *, optional=False):
    import review_config as config

    path = path or current().REGISTRY
    try:
        data = strict_json(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        if (optional and not os.getenv("CODE_REVIEW_REGISTRY") and not config.INTEGRATED
                and not getattr(getattr(current(), "runtime", None), "explicit_registry", False)):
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
        if not isinstance(rules, list) or any(not isinstance(r, str) for r in rules):
            raise ValueError(f"{name}.review_exclude requires a list of relative paths")
        if rules:
            meta["review_exclude"] = [normalize_rule(rule) for rule in rules]
        if meta.get("review_output", "artifact") not in ("artifact", "findings"):
            raise ValueError(f"Invalid review_output for {name}")
    return projects


def normalize_rule(rule):
    raw = rule.strip().replace("\\", "/")
    rule = posixpath.normpath(raw)
    if rule == "." or PureWindowsPath(rule).anchor or ".." in raw.split("/") or "\0" in raw:
        raise ValueError("review_exclude requires a list of relative paths")
    return rule


def excluded_by(path, root, rule):
    if not path.is_relative_to(root):
        return False
    pattern = os.path.normcase(rule)
    rel = path.relative_to(root)
    for candidate in (rel, *rel.parents):
        name = os.path.normcase(str(candidate))
        if (name == pattern or fnmatch.fnmatchcase(name, pattern)
                or "[" in pattern and fnmatch.fnmatchcase(name, pattern.replace("[", "[[]"))):
            return True
    return False


def git_env():
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith("GIT_CONFIG") and k.upper() not in {
                                 "GIT_EXTERNAL_DIFF", "GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR",
                                 "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                                 "GIT_PREFIX", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES"}}


def run_git(repo, *args, decode_stdout="strict", timeout=120, check=False):
    """Run local Git plumbing and decode names on the caller's thread, including on Windows."""
    import review_config as config
    options = ["-c", "core.fsmonitor=false", "-c", "core.pager=cat",
               "-c", "diff.external=", "-c", "protocol.ext.allow=never"]
    if config.INTEGRATED:
        options += ["-c", "safe.directory=" + Path(repo).resolve().as_posix()]
    if args[0] in ("diff", "log"):
        args = (args[0], "--no-ext-diff", "--no-textconv", *args[1:])
    result = subprocess.run(["git", "-C", str(repo), *options, *args], env={**git_env(), "LC_ALL": "C"},
                            capture_output=True, timeout=timeout, check=check)
    if decode_stdout and isinstance(result.stdout, bytes):
        result.stdout = result.stdout.decode("utf-8", decode_stdout)
    if isinstance(getattr(result, "stderr", None), bytes):
        result.stderr = result.stderr.decode("utf-8", "replace")
    return result
