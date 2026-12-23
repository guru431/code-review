"""Input validation and Git environment shared by standalone and embedded review."""

import json
import os
from pathlib import Path


def tr(english, russian):
    import review_config as config

    return russian if getattr(config, "ru", config.INTEGRATED) else english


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
    import review_config as config

    path = path or config.REGISTRY
    try:
        data = strict_json(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        if optional and not os.getenv("CODE_REVIEW_REGISTRY") and not config.INTEGRATED:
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


def git_env():
    return {k: v for k, v in os.environ.items()
            if k.upper() not in {"GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR",
                                 "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                                 "GIT_PREFIX", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES"}}
