"""Local evidence inspection, consent changes, human verification and offline evaluation."""
import json
import re
from datetime import datetime
from pathlib import Path

import review_config as config
from review_runtime import StatePaths
from crutils import atomic_write_text, finding_hash, mask_secrets, project_root_hash
from patterns.evidence import audit, summarize_evidence
from patterns import autopromote as ap, catalog_build as catalog, extract, promote, signatures as sig, store

ROOT = config.PATTERNS_DIR
DATA = ROOT / "data"
EVIDENCE = DATA / "evidence.json"
CONFIRMED = DATA / "confirmed.json"
LOG = DATA / "decisions.json"
INACTIVE = ROOT / "inactive.json"
FILES = [ap.CATALOG_MD, ap.CANDIDATES_MD, ap.ARCHIVE_MD, EVIDENCE, LOG, INACTIVE,
         DATA / "members.json", DATA / "revoked.json", DATA / "refresh.json",
         DATA / "fixed_corpus.jsonl", DATA / "findings.jsonl", DATA / "stats.json",
         CONFIRMED, sig.CANDIDATE_SIG, sig.CATALOG_SIG, ROOT / "catalog.json", ROOT / "known-antipatterns.md"]


def runtime_paths(runtime):
    patterns = runtime.home / "patterns"
    return dict(ROOT=patterns, DATA=patterns / "data", EVIDENCE=patterns / "data/evidence.json",
                CONFIRMED=patterns / "data/confirmed.json", LOG=patterns / "data/decisions.json",
                INACTIVE=patterns / "inactive.json", FILES=[patterns / p.relative_to(ROOT) for p in FILES])


state_paths = StatePaths(globals(), runtime_paths)


def text(p):
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def facts(rec):
    return summarize_evidence(rec["sources"], rec.get("fixes", []), ap.project_groups())


def inspect():
    evidence = store.load(state_paths.EVIDENCE, {})
    checklist = text(state_paths.ROOT / "known-antipatterns.md")
    rules = catalog.parse_catalog(text(ap.state_paths.CATALOG_MD))
    for p in rules:
        rec = evidence.get(p["id"], {})
        p["included"] = catalog.included(checklist, p["id"])
        p["reason"] = "included" if p["included"] else ("hypothesis" if p["status"] == "hypothesis"
                                                        else "inactive_or_budget")
        p["evidence"] = facts(rec) if rec else p["freq"]
        p["recheck"] = bool(rec.get("recheck"))
    candidates = ap.parse_candidates(text(ap.state_paths.CANDIDATES_MD))
    csig = sig.load_signatures(sig.state_paths.CANDIDATE_SIG)
    membership = store.load(state_paths.DATA / "members.json", {})
    for c in candidates:
        c["key"] = sig.candidate_id(c)
        c["signatures"] = csig.get(c["key"], [])
        sources = [membership[key] for key in c["signatures"] if key in membership]
        c["locations"] = summarize_evidence(sources, [], ap.project_groups())["locations"]
        c["families"] = sorted({ap.family(m) for f in sources for m in f.get("models", []) if ap.family(m)})
    fixes = []
    for line in text(state_paths.DATA / "fixed_corpus.jsonl").splitlines():
        x = config.strict_json(line)
        if x.get("commit"):
            fixes.append({"id": extract.fix_id(x), "project": x["project"], "status": x["status"],
                          "commit": x["commit"], "title": x["title"]})
    models = {m for f in membership.values() for m in f.get("models", [])}
    models.update(row["model_id"] for rec in evidence.values() for row in rec.get("sources", [])
                  if row.get("model_id"))
    unknown = sorted(m for m in models if not ap.family(m))
    warnings = audit(rules, evidence, sig.load_signatures(sig.state_paths.CATALOG_SIG), store.load(state_paths.INACTIVE, []))
    return {"warnings": warnings, "unknown_models": unknown, "candidates": candidates, "rules": rules, "fixes": fixes,
            "archive": text(ap.state_paths.ARCHIVE_MD), "decisions": store.load(state_paths.LOG, [])}


def update_rule(ident, status, evidence=None):
    md = text(ap.state_paths.CATALOG_MD)
    fields = {"Status": status}
    if evidence:
        info = facts(evidence)
        if not info["can_verify"]:
            raise ValueError("Insufficient independent evidence")
        fields["Freq"] = (f"findings={info['locations']} projects={info['projects']} "
                          f"models={len(info['families'])} fixed=yes")
        fields["Directories"] = info["directories"]
    atomic_write_text(ap.state_paths.CATALOG_MD, catalog.replace_fields(md, ident, fields))
    store.save(state_paths.INACTIVE, sorted(set(store.load(state_paths.INACTIVE, [])) - {ident}))


def record(action, key, reason=""):
    history = store.load(state_paths.LOG, [])
    history.append({"date": datetime.now().isoformat(timespec="seconds"), "action": action,
                    "key": key, "reason": mask_secrets(reason)})
    store.save(state_paths.LOG, history)


def revoke(project, apply=False):
    roots = extract.registered_projects()
    evidence = store.load(state_paths.EVIDENCE, {})
    candidates = sig.load_signatures(sig.state_paths.CANDIDATE_SIG)
    patterns = sig.load_signatures(sig.state_paths.CATALOG_SIG)
    inactive = set(store.load(state_paths.INACTIVE, []))
    membership = store.load(state_paths.DATA / "members.json", {})
    fixes = [config.strict_json(line) for line in text(state_paths.DATA / "fixed_corpus.jsonl").splitlines() if line.strip()]
    findings = [config.strict_json(line) for line in text(state_paths.DATA / "findings.jsonl").splitlines() if line.strip()]
    records = [*membership.values(), *fixes, *findings]
    for rec in evidence.values():
        records.extend(rec.get("sources", []))
        records.extend(rec.get("fixes", []))

    def fingerprint(r):
        return r.get("root") or r.get("project_root_hash")

    aliases = {project}
    if config.INTEGRATED and project in roots:
        try:
            aliases.add(roots[project].relative_to(config.PROJECTS_ROOT.resolve()).as_posix())
        except ValueError:
            pass
    root_ids = {fingerprint(r) for r in records if r.get("project") in aliases and fingerprint(r)}
    if project in roots:
        root_ids.add(project_root_hash(roots[project]))
    elif re.fullmatch(r"[a-fA-F0-9]{64}", project):
        root_ids.add(project.lower())
    elif not any(r.get("project") == project for r in records):
        raise ValueError("Unknown project or fingerprint")

    def revoked(record):
        return record.get("project") in aliases or fingerprint(record) in root_ids

    preview = catalog.parse_catalog(text(ap.state_paths.CATALOG_MD))
    status = {p["id"]: p["status"] for p in preview}
    hashes = {key for key, value in membership.items() if revoked(value)}
    for f in findings:
        if revoked(f):
            hashes.update((sig.observation(f), sig.legacy_observation(f), finding_hash(f)))
    for r in records:
        if revoked(r):
            hashes.update(r[k] for k in ("hash", "legacy", "finding_hash") if r.get(k))

    affected = {}
    for key, rec in evidence.items():
        remaining = {k: [r for r in rec.get(k, []) if not revoked(r)] for k in ("sources", "fixes")}
        if any(remaining[k] != rec.get(k, []) for k in remaining):
            info = affected[key] = facts(remaining)
            gate = "can_hypothesize" if status.get(key) == "hypothesis" else "can_verify"
            if not info[gate]:
                inactive.add(key)
            rec.update(remaining)
    touched = {k: len(set(v)-hashes) for k, v in candidates.items() if set(v) & hashes}
    for key, values in patterns.items():
        if hashes.intersection(values) and not set(values) - hashes and key not in evidence:
            inactive.add(key)
    checklist = catalog.to_known_antipatterns([p for p in preview if p["id"] not in inactive])
    if apply:
        for key, count in touched.items():
            if not count:
                candidates.pop(key)
                if ap.state_paths.CANDIDATES_MD.exists():
                    promote.remove_candidate(ap.state_paths.CANDIDATES_MD, key)
        for table, file in [(patterns, sig.state_paths.CATALOG_SIG), (candidates, sig.state_paths.CANDIDATE_SIG)]:
            sig.save_signatures(file, {k: sorted(set(v)-hashes) for k, v in table.items()})
        store.save(state_paths.DATA / "members.json", {k: v for k, v in membership.items() if not revoked(v)})
        revoked_ids = {extract.fix_id(f) for f in fixes if revoked(f) and f.get("commit")}
        for rec in records:
            if revoked(rec) and rec.get("id"):
                revoked_ids.add(rec["id"])
        store.save(state_paths.CONFIRMED, sorted(set(store.load(state_paths.CONFIRMED, [])) - revoked_ids))
        store.save(state_paths.INACTIVE, sorted(inactive))
        store.save(state_paths.EVIDENCE, evidence)
        store.save(state_paths.DATA / "refresh.json", {})
        store.save(state_paths.DATA / "revoked.json", sorted(set(store.load(state_paths.DATA / "revoked.json", [])) | root_ids))
        if fixes or findings:
            retained = [f for f in findings if not revoked(f)]
            extract.write_dataset(retained, [x for x in fixes if not revoked(x)], extract.build_stats(retained), state_paths.DATA)
        record("revoke", project)
        if preview:
            catalog.build(ap.state_paths.CATALOG_MD, state_paths.ROOT)
    return {"root": next(iter(sorted(root_ids)), project), "roots": sorted(root_ids),
            "rules": affected, "candidates": touched, "inactive": sorted(inactive),
            "checklist": checklist, "applied": apply}


def evaluate(samples, versions):
    """Compare saved binary judgements, counting missing labels separately."""
    pairs = config.strict_json(samples.read_text(encoding="utf-8"))
    results = {}
    for path in versions:
        if not path.is_file():
            raise FileNotFoundError(path)
        md = text(path)
        if not catalog.parse_catalog(md):
            raise ValueError("Empty catalog")
        if bad := catalog.gate_violations(md):
            raise ValueError(", ".join(bad))
        checklist = catalog.to_known_antipatterns(catalog.parse_catalog(md))
        scores = {"misses": [], "false_positives": [], "unrated": [], "correct": 0,
                  "characters": len(checklist)}
        for pair in pairs:
            ratings = pair["ratings"].get(path.as_posix(), pair["ratings"].get(str(path)))
            if ratings is None:
                if sum(p.name == path.name for p in versions) != 1 and path.name in pair["ratings"]:
                    raise ValueError("Ambiguous ratings, use catalog paths")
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
    from review import pattern_args
    args = pattern_args("", argv)
    if args.action == "inspect":
        result = inspect()
    elif args.action == "evaluate":
        result = evaluate(args.samples, args.versions)
    elif args.action == "revoke" and not args.apply:
        result = revoke(args.project)
    else:
        with store.transaction(state_paths.ROOT, state_paths.FILES):
            if args.action == "confirm-fix":
                x = next((f for f in inspect()["fixes"] if f["id"] == args.id), None)
                if not x or x["status"] in ("declined", "archived") or not extract.allowed(x["project"]):
                    raise ValueError("Fix unavailable or project not eligible")
                store.save(state_paths.CONFIRMED, sorted(set(store.load(state_paths.CONFIRMED, [])) | {args.id}))
                record("confirm-fix", args.id)
                result = x
            elif args.action == "decide":
                ident = args.id
                if args.decision == "reject":
                    candidate = next((c for c in inspect()["candidates"] if c["key"] == ident), None)
                    if candidate:
                        ap.archive([f"- **{candidate['title']}** [{ident}] — " +
                                    " ".join(mask_secrets(args.reason).split())])
                        promote.remove_candidate(ap.state_paths.CANDIDATES_MD, ident)
                        sig.reject(ident)
                    elif any(p["id"] == ident for p in inspect()["rules"]):
                        store.save(state_paths.INACTIVE, sorted(set(store.load(state_paths.INACTIVE, [])) | {ident}))
                    else:
                        raise ValueError("Unknown candidate or rule")
                elif args.decision == "verify":
                    evidence = store.load(state_paths.EVIDENCE, {})
                    if ident not in evidence:
                        raise ValueError("No verifiable sources")
                    update_rule(ident, "verified", evidence[ident])
                    evidence[ident]["recheck"] = False
                    store.save(state_paths.EVIDENCE, evidence)
                else:
                    update_rule(ident, "hypothesis")
                record(args.decision, ident, args.reason)
                if ap.state_paths.CATALOG_MD.exists():
                    catalog.build(ap.state_paths.CATALOG_MD, state_paths.ROOT)
                result = {"id": ident, "decision": args.decision}
            else:
                result = revoke(args.project, True)
    print(json.dumps(result, ensure_ascii=False))
    return 0
