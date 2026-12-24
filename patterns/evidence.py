"""Independent locations and model families used by both inspection and promotion."""
from functools import lru_cache
import os
from pathlib import Path
import posixpath
import re

from patterns import extract
from review_inputs import read_projects, strict_json


@lru_cache(maxsize=4)
def _aliases(raw):
    mapping = strict_json(raw)
    if not isinstance(mapping, dict) or not all(
            k.strip() and isinstance(v, str) and v.strip() for k, v in mapping.items()):
        raise ValueError("CODE_REVIEW_MODEL_FAMILIES requires a JSON object of model names to families")
    return {k.strip().casefold(): v.strip().casefold() for k, v in mapping.items()}


def family(model):
    full = (model or "").strip().casefold()
    aliases = _aliases(os.getenv("CODE_REVIEW_MODEL_FAMILIES") or "{}")
    if full in aliases:
        return aliases[full]
    for name in re.split(r"[/.:]", full):
        if name in aliases:
            return aliases[name]
        for prefix, fam in (("glm", "glm"), ("dsflash", "deepseek"), ("dspro", "deepseek"),
                            ("deepseek", "deepseek"), ("kimi", "kimi"), ("minimax", "minimax"),
                            ("qwen", "qwen"), ("gpt", "gpt"), ("claude", "claude"), ("gemini", "gemini"),
                            ("llama", "llama"), ("mistral", "mistral"), ("codestral", "mistral"),
                            ("grok", "grok")):
            if name.startswith(prefix):
                return fam
        if re.match(r"o[134](?:-|$)", name):
            return "gpt"
    return ""


def normalize(path):
    return posixpath.normpath(path.replace("\\", "/")).casefold()


def project_groups(path=None):
    if path is None:
        roots = extract.snapshot()[1]
    else:
        path = Path(path)
        if not path.is_file():
            return {}
        roots = {n: (path.parent / m["path"].replace("\\", "/")).resolve()
                 for n, m in read_projects(path).items()}
    paths = {name: normalize(str(root)) for name, root in roots.items()}
    groups = {}
    for name, root in paths.items():
        parents = [n for n, p in paths.items() if root == p or root.startswith(p.rstrip("/") + "/")]
        groups[name] = min(parents, key=lambda n: (len(paths[n]), n))
    return groups


def summarize_evidence(sources, fixes, groups):
    locations, directories, projects, families = set(), set(), set(), set()
    for source in sources:
        name = source["project"]
        project = groups.get(name, name)
        file = normalize(source["file"])
        projects.add(project)
        directories.add((project, normalize(source.get("directory", posixpath.dirname(file)))))
        root = source.get("root") or source.get("project_root_hash") or project
        locations.add((root, file))
        # Stored evidence already contains the normalized family, logs contain model IDs.
        model = source.get("model", "")
        if source.get("model_id"):
            model = family(source["model_id"])
        fam = source.get("family") or (model if "hash" in source else family(model))
        if fam:
            families.add(fam)
    independent = len(locations) >= 2 and (len(projects) >= 2 or len(directories) >= 3)
    return dict(projects=len(projects), directories=len(directories), locations=len(locations),
                families=sorted(families), fixes=fixes, can_verify=independent and bool(fixes),
                can_hypothesize=independent and len(families) >= 2)


def audit(rules, records, signatures, inactive):
    by_id = {r["id"]: r for r in rules}
    warnings = []
    for key in sorted((set(records) | set(signatures) | set(inactive)) - by_id.keys()):
        warnings.append(f"{key}: no matching catalog rule")
    groups = project_groups() if records else {}
    for key in sorted(records.keys() & by_id.keys()):
        record = records[key]
        info = summarize_evidence(record["sources"], record.get("fixes", []), groups)
        rule = by_id[key]
        freq = rule["freq"]
        if (info["locations"], info["projects"], len(info["families"]), bool(info["fixes"]), info["directories"]) != (
                freq["findings"], freq["projects"], freq["models"], freq["fixed"], rule["directories"]):
            warnings.append(f"{key}: catalog counts differ from stored evidence")
        recorded = set(signatures.get(key, []))
        if any(not recorded.intersection((s.get("hash"), s.get("legacy"))) for s in record["sources"]):
            warnings.append(f"{key}: missing source signatures")
        supported = info["can_verify"] if rule["status"] == "verified" else info["can_hypothesize"]
        if not supported and key not in inactive:
            warnings.append(f"{key}: active rule lacks independent support")
    return warnings
