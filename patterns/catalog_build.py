"""Compile the local catalog into JSON and a bounded review checklist."""
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from review_runtime import StatePaths
from crutils import atomic_write_text, _markdown_lines
from patterns.evidence import audit
from patterns import store, signatures
from review_config import INTEGRATED, PATTERNS_DIR, SKILL_CATALOG
from review_inputs import tr

SEED = Path(__file__).resolve().parent / "seed" / "CATALOG.md"
_HEADER = re.compile(r"^###\s+(AP-\d+)\s+·\s+(.+?)\s+\[([^\]]+)\]\s+\[(P[123])\]\s*$", re.M)
_FIELD_START = re.compile(r"^\*\*(\w+):\*\*\s*(.*)$")
# Candidates may have an unknown model count.
_FREQ = re.compile(r"findings=(\d+)\s+projects=(\d+)\s+models=(\d+|\?)(?:\s+fixed=(yes|no))?")
_SEV_W = {"P1": 3, "P2": 2, "P3": 1}


def runtime_paths(runtime):
    patterns = runtime.home / "patterns"
    return dict(PATTERNS_DIR=patterns)


state_paths = StatePaths(globals(), runtime_paths)


def headings(md):
    return [(pos, line.rstrip("\r\n")) for pos, line in _markdown_lines(md)
            if re.match(r"^#{1,3}\s", line)]


def rule_blocks(md):
    boundaries = headings(md) + [(len(md), "")]
    for (pos, heading), (end, _) in zip(boundaries, boundaries[1:]):
        if match := _HEADER.fullmatch(heading):
            yield pos, end, match


def replace_fields(md, ident, fields):
    for start, end, heading in rule_blocks(md):
        if heading[1] != ident:
            continue
        block = md[start:end]
        changes = []
        pending = dict(fields)
        for offset, line in _markdown_lines(block):
            match = _FIELD_START.match(line)
            if match and match[1] in pending:
                key = match[1]
                changes.append((offset, offset + len(line), f"**{key}:** {pending.pop(key)}\n"))
        for a, b, text in reversed(changes):
            block = block[:a] + text + block[b:]
        if pending:
            block = block.rstrip() + "\n" + "".join(f"**{k}:** {v}\n" for k, v in pending.items()) + "\n"
        return md[:start] + block + md[end:]
    raise ValueError("Unknown rule")


def included(checklist, ident):
    return any(line.startswith(f"- [{ident} · ") for line in checklist.splitlines())


def _parse_fields(body: str) -> dict:
    fields, cur = {}, None
    for _, line in _markdown_lines(body):
        if line.startswith(("# ", "## ", "### ")):
            break
        m = _FIELD_START.match(line)
        if m:
            cur = m.group(1).lower()
            if cur in fields:
                raise ValueError(f"Duplicate rule field {cur}")
            fields[cur] = m.group(2).strip()
        elif cur and line.strip() and not line.startswith(("###", "## ")):
            fields[cur] = (fields[cur] + " " + line.strip()).strip()
    return fields


def parse_catalog(md: str) -> list[dict]:
    pats = []
    for pos, end, h in rule_blocks(md):
        body = md[pos + h.end():end]
        f = _parse_fields(body)
        fm = _FREQ.search(f.get("freq", ""))
        freq = {"findings": 0, "projects": 0, "models": 0, "fixed": False}
        if fm:
            freq = {"findings": int(fm.group(1)), "projects": int(fm.group(2)),
                    "models": int(fm.group(3)) if fm.group(3) != "?" else 0,
                    "fixed": fm.group(4) == "yes"}
        # Embedded catalogs may predate the explicit status field.
        default_status = "verified" if INTEGRATED and "status" not in f else "hypothesis"
        pats.append({
            "id": h.group(1), "title": h.group(2).strip(),
            "platforms": [p.strip() for p in h.group(3).split(",") if p.strip()],
            "severity": h.group(4), "freq": freq,
            "directories": int(f.get("directories", "0")) if f.get("directories", "0").isdigit() else 0,
            "symptom": f.get("symptom", ""), "detect": f.get("detect", ""),
            "avoid": f.get("avoid", ""),
            "status": f.get("status", default_status).strip().lower(),
            "counterexample": f.get("counterexample", ""),
            "examples": [e.strip() for e in f.get("example", "").split(",") if e.strip()],
            "links": [x.strip() for x in f.get("links", "").split(",") if x.strip()],
        })
    return pats


def gate_violations(md):
    pats = parse_catalog(md)
    errors, ids = [], set()
    for _, raw in _markdown_lines(md):
        line = raw.rstrip("\r\n")
        if (line.startswith("### ") or re.match(r"^#+\s+AP-", line)) and not _HEADER.fullmatch(line):
            errors.append(f"Invalid heading: {line[:80]}")
    for p in pats:
        ident, fr = p["id"], p["freq"]
        if ident in ids:
            errors.append(f"{ident}: duplicate ID")
        ids.add(ident)
        if not all(p[k] for k in ("detect", "avoid", "symptom", "platforms")):
            errors.append(f"{ident}: missing fields")
        if (p["status"] not in ("hypothesis", "verified")
                or (p["status"] == "verified" and not fr["fixed"])
                or (fr["projects"] < 2 and p["directories"] < 3)
                or fr["findings"] < max(2, fr["projects"], p["directories"])
                or (not fr["fixed"] and fr["models"] < 2)):
            errors.append(f"{ident}: insufficient evidence")
    return errors


def _score(p: dict) -> float:
    fr = p["freq"]
    boost = 1.5 if (fr["models"] >= 2 or fr["fixed"]) else 1.0
    return fr["findings"] * _SEV_W.get(p["severity"], 1) * boost


def _trim_detect(det: str, limit: int = 200) -> str:
    """Prefer cutting at a sentence or word boundary."""
    if len(det) <= limit:
        return det
    window = det[:limit]
    cut = max(window.rfind("; "), window.rfind(". "))
    if cut < limit // 2:
        cut = window.rfind(" ")
    return (window[:cut].rstrip(" ;.,") if cut > 0 else window.rstrip()) + " …"


def to_known_antipatterns(patterns: list[dict], budget: int = 12000) -> str:
    """Only verified entries can affect future reviews."""
    head = ("## Recurring patterns\n\n"
            "Check for evidence before reporting an issue. Skip patterns that do not apply.\n\n")
    if len(head) >= budget:
        return ""
    lines = []
    verified = [p for p in patterns if p["status"] == "verified"]
    for p in sorted(verified, key=_score, reverse=True):
        plats = "/".join(p["platforms"])
        line = f"- [{p['id']} · {plats}/{p['severity']}] {p['title']} — check for {_trim_detect(p['detect'])}"
        if p["counterexample"]:
            line += f" | exception {_trim_detect(p['counterexample'], 160)}"
        if len(head) + len("\n".join(lines + [line])) + 1 > budget:
            continue
        lines.append(line)
    return head + "\n".join(lines) + "\n" if lines else ""


def to_portable(patterns: list[dict]) -> list[dict]:
    """Omit source paths from the optional local export."""
    return [{k: v for k, v in p.items() if k not in ("examples", "links")} for p in patterns]


def export_skill_catalog(patterns: list[dict], dest: Path | None = None) -> bool:
    """Only write to a configured, existing directory."""
    dest = dest if dest is not None else SKILL_CATALOG
    if dest is None or not dest.parent.is_dir():
        return False
    try:
        atomic_write_text(dest, json.dumps({"patterns": to_portable(patterns)},
                                           ensure_ascii=False, indent=2))
    except OSError as exc:
        print(f"Optional catalog export failed ({exc})", file=sys.stderr)
        return False
    return True


def initialize_catalog(catalog_md: Path) -> None:
    if catalog_md.exists():
        return
    if INTEGRATED:
        raise FileNotFoundError(catalog_md)
    catalog_md.parent.mkdir(parents=True, exist_ok=True)
    # Never replace a concurrently created user catalog.
    seed = SEED.read_text(encoding="utf-8")
    with catalog_md.open("x", encoding="utf-8", newline="\n") as out:
        out.write(seed)


def build(catalog_md: Path, out_dir: Path) -> None:
    md = Path(catalog_md).read_text(encoding="utf-8")
    errors = gate_violations(md)
    if errors:
        raise ValueError(", ".join(errors))
    pats = parse_catalog(md)
    if not pats:
        raise ValueError("Catalog has no recognizable AP entries")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    inactive = set(store.load(out_dir / "inactive.json", []))
    table = signatures.load_signatures(out_dir / "data/catalog_signatures.json")
    for warning in audit(pats, store.load(out_dir / "data/evidence.json", {}), table, inactive):
        print(warning, file=sys.stderr)
    for p in pats:
        if p["id"] in inactive:
            p["status"] = "inactive"
    orphans = set(table) - {p["id"] for p in pats}
    if orphans:
        print(f"Reserved IDs without rules: {sorted(orphans)}. Inspect signatures before removal.", file=sys.stderr)
    checklist = to_known_antipatterns(pats)
    omitted = sum(p["status"] == "verified" and not included(checklist, p["id"]) for p in pats)
    if omitted:
        print(f"Rules over prompt budget: {omitted}", file=sys.stderr)
    atomic_write_text(out_dir / "catalog.json", json.dumps({"patterns": pats}, ensure_ascii=False, indent=2))
    atomic_write_text(out_dir / "known-antipatterns.md", checklist)
    export_skill_catalog(pats)
    print(tr(f"Built {len(pats)} patterns in {out_dir}", f"Собрано правил {len(pats)} в {out_dir}"), file=sys.stderr)


def main(argv=None) -> int:
    from review import pattern_args
    args = pattern_args("build", argv)
    catalog = state_paths.PATTERNS_DIR / "CATALOG.md"
    with store.transaction(state_paths.PATTERNS_DIR, [state_paths.PATTERNS_DIR / "catalog.json", state_paths.PATTERNS_DIR / "known-antipatterns.md"]):
        initialize_catalog(catalog)
        build(catalog, state_paths.PATTERNS_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
