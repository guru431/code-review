"""Limit feature proposals to concrete, project-specific needs."""
import re

MAX_FEATURES = 3

BLACKLIST = re.compile(
    r"(unit[- ]?тест|добав(ить|ьте)\s+тест|test coverage|покрыти[ея]\s+тест|"
    r"логирован|logging|дашборд|dashboard|ci/?cd|конвейер\s+ci|"
    r"монитор(инг|)|документац|типизац|type hints|рефактор\w*\s+для\s+чистот|"
    r"unit[- ]?tests?|add tests?|monitoring|documentation|\braci\b|\btco\b|user stor)",
    re.IGNORECASE,
)


def apply_antinoise_filter(findings: list[dict], sunset: bool) -> list[dict]:
    out: list[dict] = []
    feature_count = 0
    for f in findings:
        dim = f.get("dimension")
        if dim == "feature":
            if sunset:
                continue
            pain = f.get("pain")
            if not isinstance(pain, str) or not pain.strip():
                continue
            haystack = f"{f.get('description','')} {f.get('suggestion','')}"
            if BLACKLIST.search(haystack):
                continue
            if feature_count >= MAX_FEATURES:
                continue
            feature_count += 1
        out.append(f)
    return out
