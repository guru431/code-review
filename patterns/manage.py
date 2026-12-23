"""Local evidence inspection, consent changes, human verification and offline evaluation."""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path

import review_config as config
from crutils import atomic_write_text, mask_secrets, project_root_hash
from patterns import autopromote as ap, catalog_build as catalog, extract, promote, signatures as sig, store

ROOT = config.PATTERNS_DIR
DATA = ROOT / "data"
EVIDENCE = DATA / "evidence.json"
CONFIRMED = DATA / "confirmed.json"
LOG = DATA / "decisions.json"
INACTIVE = ROOT / "inactive.json"
FILES = [ap.CATALOG_MD, ap.CANDIDATES_MD, ap.ARCHIVE_MD, EVIDENCE, LOG, INACTIVE,
         CONFIRMED, sig.CANDIDATE_SIG, sig.CATALOG_SIG, ROOT / "catalog.json", ROOT / "known-antipatterns.md"]


def text(p):
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def facts(rec):
    groups = ap.project_groups()
    places = {(groups.get(f["project"], f["project"]), f["directory"]) for f in rec["sources"]}
    models = sorted({f["model"] for f in rec["sources"] if f["model"]})
    projects = len({name for name, _ in places})
    locations = len({(f["root"], f["file"]) for f in rec["sources"]})
    independent = locations >= 2 and (projects >= 2 or len(places) >= 3)
    return {"projects": projects, "directories": len(places), "locations": locations,
            "families": models, "fixes": rec.get("fixes", []),
            "can_verify": independent and bool(rec.get("fixes")),
            "can_hypothesize": independent and len(models) >= 2}


def inspect():
    evidence = store.load(EVIDENCE, {})
    checklist = text(ROOT / "known-antipatterns.md")
    rules = catalog.parse_catalog(text(ap.CATALOG_MD))
    for p in rules:
        rec = evidence.get(p["id"], {})
        p["included"] = f"[{p['id']} ·" in checklist
        p["reason"] = "included" if p["included"] else ("hypothesis" if p["status"] == "hypothesis"
                                                        else "inactive_or_budget")
        p["evidence"] = facts(rec) if rec else p["freq"]
        p["recheck"] = bool(rec.get("recheck"))
    candidates = ap.parse_candidates(text(ap.CANDIDATES_MD))
    csig = sig.load_signatures(sig.CANDIDATE_SIG)
    membership = store.load(DATA / "members.json", {})
    for c in candidates:
        c["key"] = sig.candidate_id(c)
        c["signatures"] = csig.get(c["key"], [])
        sources = [membership[key] for key in c["signatures"] if key in membership]
        c["locations"] = len({(f["root"], f["file"]) for f in sources})
        c["families"] = sorted({ap.family(m) for f in sources for m in f.get("models", []) if ap.family(m)})
    fixes = []
    for line in text(DATA / "fixed_corpus.jsonl").splitlines():
        x = config.strict_json(line)
        if x.get("commit"):
            fixes.append({"id": extract.fix_id(x), "project": x["project"], "status": x["status"],
                          "commit": x["commit"], "title": x["title"]})
    return {"candidates": candidates, "rules": rules, "fixes": fixes,
            "archive": text(ap.ARCHIVE_MD), "decisions": store.load(LOG, [])}


def update_rule(ident, status, evidence=None):
    md = text(ap.CATALOG_MD)
    section = re.search(r"(?ms)^### " + re.escape(ident) + r" · .*?(?=^#{2,3} |\Z)", md)
    if not section:
        raise ValueError("Unknown rule")
    block = re.sub(r"(?m)^\*\*Status:\*\* .+$", f"**Status:** {status}", section[0])
    if evidence:
        info = facts(evidence)
        if not info["can_verify"]:
            raise ValueError("Insufficient independent evidence")
        freq = (f"**Freq:** findings={info['locations']} projects={info['projects']} "
                f"models={len(info['families'])} fixed=yes\n**Directories:** {info['directories']}")
        block = re.sub(r"(?m)^\*\*Directories:\*\* .+\n", "", block)
        block = re.sub(r"(?m)^\*\*Freq:\*\* .+$", freq, block)
    atomic_write_text(ap.CATALOG_MD, md[:section.start()] + block + md[section.end():])


def record(action, key, reason=""):
    history = store.load(LOG, [])
    history.append({"date": datetime.now().isoformat(timespec="seconds"), "action": action,
                    "key": key, "reason": mask_secrets(reason)})
    store.save(LOG, history)


def revoke(project, apply=False):
    roots = extract.registered_projects()
    root = project_root_hash(roots[project]) if project in roots else project
    evidence = store.load(EVIDENCE, {})
    candidates = sig.load_signatures(sig.CANDIDATE_SIG)
    patterns = sig.load_signatures(sig.CATALOG_SIG)
    inactive = set(store.load(INACTIVE, []))
    affected = {}
    membership = store.load(DATA / "members.json", {})
    hashes = {key for key, value in membership.items() if value.get("root") == root}
    for key, rec in evidence.items():
        remaining = {k: [r for r in rec[k] if r.get("root") != root] for k in ("sources", "fixes")}
        if any(remaining[k] != rec[k] for k in remaining):
            hashes.update(r["hash"] for r in rec["sources"] if r.get("root") == root)
            info = facts(remaining)
            affected[key] = info
            if not info["can_verify"]:
                inactive.add(key)
            evidence[key] = remaining
    touched = {k: len(set(v)-hashes) for k, v in candidates.items() if set(v) & hashes}
    preview = catalog.parse_catalog(text(ap.CATALOG_MD))
    checklist = catalog.to_known_antipatterns([p for p in preview if p["id"] not in inactive])
    if apply:
        for table, file in [(patterns, sig.CATALOG_SIG), (candidates, sig.CANDIDATE_SIG)]:
            sig.save_signatures(file, {k: sorted(set(v)-hashes) for k, v in table.items()})
        store.save(DATA / "members.json", {k: v for k, v in membership.items() if k not in hashes})
        store.save(INACTIVE, sorted(inactive))
        store.save(EVIDENCE, evidence)
        record("revoke", root)
        if preview:
            catalog.build(ap.CATALOG_MD, ROOT)
    return {"root": root, "rules": affected, "candidates": touched, "inactive": sorted(inactive),
            "checklist": checklist, "applied": apply}


def evaluate(samples, versions):
    """Compare saved binary judgements, counting missing labels separately."""
    pairs = config.strict_json(samples.read_text(encoding="utf-8"))
    results = {}
    for path in versions:
        md = text(path)
        if bad := catalog.gate_violations(md):
            raise ValueError(", ".join(bad))
        checklist = catalog.to_known_antipatterns(catalog.parse_catalog(md))
        scores = {"misses": [], "false_positives": [], "unrated": [], "correct": 0,
                  "characters": len(checklist)}
        for pair in pairs:
            ratings = pair["ratings"].get(path.name, {})
            for case in ("defect", "correct"):
                hit = ratings.get(case)
                label = [pair["rule"], case, pair[case]]
                if type(hit) is not bool:
                    scores["unrated"].append(label)
                elif hit == (case == "defect"):
                    scores["correct"] += 1
                else:
                    scores["misses" if case == "defect" else "false_positives"].append(label)
        results[str(path)] = scores
    return results


def main(argv):
    parser = argparse.ArgumentParser(prog="review.py patterns", description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("inspect", help="Inspect evidence and decisions")
    confirm = commands.add_parser("confirm-fix", help="Attest to a manually inspected fix")
    confirm.add_argument("id")
    reject = commands.add_parser("decide", help="Record a local rule decision")
    reject.add_argument("id")
    reject.add_argument("decision", choices=("reject", "hypothesis", "verify"))
    reject.add_argument("--reason", required=True)
    withdraw = commands.add_parser("revoke", help="Preview or apply removal of project evidence")
    withdraw.add_argument("project")
    withdraw.add_argument("--apply", action="store_true")
    score = commands.add_parser("evaluate", help="Compare saved judgements without model calls")
    score.add_argument("samples", type=Path)
    score.add_argument("versions", nargs="+", type=Path)
    args = parser.parse_args(argv)
    if args.action == "inspect":
        result = inspect()
    elif args.action == "evaluate":
        result = evaluate(args.samples, args.versions)
    elif args.action == "revoke" and not args.apply:
        result = revoke(args.project)
    else:
        with store.transaction(ROOT, FILES + [DATA / "members.json"]):
            if args.action == "confirm-fix":
                x = next((f for f in inspect()["fixes"] if f["id"] == args.id), None)
                if not x or x["status"] in ("declined", "archived") or not extract.allowed(x["project"]):
                    raise ValueError("Fix unavailable or project not eligible")
                store.save(CONFIRMED, sorted(set(store.load(CONFIRMED, [])) | {args.id}))
                record("confirm-fix", args.id)
                result = x
            elif args.action == "decide":
                ident = args.id
                if args.decision == "reject":
                    candidate = next((c for c in inspect()["candidates"] if c["key"] == ident), None)
                    if candidate:
                        ap.archive([f"- **{candidate['title']}** [{ident}] — " +
                                    " ".join(mask_secrets(args.reason).split())])
                        promote.remove_candidate(ap.CANDIDATES_MD, ident)
                    elif any(p["id"] == ident for p in inspect()["rules"]):
                        store.save(INACTIVE, sorted(set(store.load(INACTIVE, [])) | {ident}))
                    else:
                        raise ValueError("Unknown candidate or rule")
                elif args.decision == "verify":
                    evidence = store.load(EVIDENCE, {})
                    if ident not in evidence:
                        raise ValueError("No verifiable sources")
                    update_rule(ident, "verified", evidence[ident])
                    evidence[ident]["recheck"] = False
                    store.save(EVIDENCE, evidence)
                else:
                    update_rule(ident, "hypothesis")
                record(args.decision, ident, args.reason)
                if ap.CATALOG_MD.exists():
                    catalog.build(ap.CATALOG_MD, ROOT)
                result = {"id": ident, "decision": args.decision}
            else:
                result = revoke(args.project, True)
    print(json.dumps(result, ensure_ascii=False))
    return 0
