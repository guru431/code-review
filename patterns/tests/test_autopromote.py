import json
import pytest

from patterns import autopromote as ap
from patterns import signatures as sig
from patterns.catalog_build import parse_catalog
from crutils import finding_hash


def _f(project, desc, model="glmflash", file="x.py"):
    return {"project": project, "file": file, "line": 7, "description": desc, "category": "bug",
            "severity": "P2", "suggestion": "s", "model": model, "date": "2026-10-01"}


def test_family_groups_aliases():
    assert ap.family("glm52") == ap.family("glmflash") == ap.family("glm-5.3-flash") == "glm"
    assert ap.family("dsflash") == "deepseek"
    assert ap.family("unknown") == "" and ap.family("") == ""
    assert ap.families([_f("a", "x", "glm52"), _f("b", "y", "glmflash")]) == {"glm"}


def test_parse_candidates_reads_counts_and_detect():
    md = ("# Anti-Pattern Candidates\n\n"
          "- **Тест на часах** [python,js-ts] [P2] — findings=1 projects=1 models=0 fixed=yes · repro есть · "
          "детект: `datetime.now()` в test_*\n"
          "- **Нет timeout** [python] [P3] — findings=3 projects=2 models=? fixed=no · детект: subprocess.run без timeout\n")
    c = ap.parse_candidates(md)
    assert [x["title"] for x in c] == ["Тест на часах", "Нет timeout"]
    assert c[0]["platform"] == "python" and c[0]["detect"] == "`datetime.now()` в test_*"
    assert (c[1]["findings"], c[1]["projects"]) == (3, 2)


def test_index_drops_weak_matches_relative_to_best():
    idx = ap.Index(["subprocess.run без timeout виснет навсегда", "subprocess timeout зависание процесса",
                    "фильтр сортировки колонки"] + [f"шум номер {i}" for i in range(40)])
    hits = idx.search(ap.tokens("subprocess.run без timeout виснет"), 5, min_score=1.0)
    assert hits and hits[0] == 0 and 2 not in hits


def _g(members=(), evidence=(), fixed=()):
    return {"members": list(members), "evidence": list(evidence), "fixed": list(fixed), "possible": True}


CAND = {"title": "Нет timeout", "platform": "python", "severity": "P3", "detect": "d", "findings": 3, "projects": 2}
GOOD = {"real": True, "generalizable": True, "duplicate_of": None, "title": "Внешний процесс без timeout",
        "symptom": "s", "detect": "d", "avoid": "a", "same_problem": [], "fixed": []}


def test_decide_needs_second_family_or_fix():
    findings = [_f("a", "1", "glm52"), _f("b", "2", "glmflash"), _f("c", "3", "dsflash")]
    one_family = ap.decide(CAND, _g(members=[0, 1], evidence=[2]), GOOD, findings, set())
    assert one_family["action"] == "pending"
    two = ap.decide(CAND, _g(members=[0, 1], evidence=[2]), dict(GOOD, same_problem=["F1"]), findings, set())
    assert two["action"] == "promote" and two["freq"] == (3, 3, 2, False)
    fixed = ap.decide(CAND, _g(members=[0, 1], fixed=[5]), dict(GOOD, fixed=["X1", "X9"]), findings, set())
    assert fixed["action"] == "promote" and fixed["fixed"] == [5]


def test_decide_counts_places_not_repeated_findings():
    findings = [_f("net", "cd~", "glm52"), _f("net", "cd~ опять", "glmflash"), _f("net", "cd~", "dsflash")]
    d = ap.decide(CAND, _g(members=[0, 1], evidence=[2]), dict(GOOD, same_problem=["F1"]), findings, set())
    assert d["action"] == "pending" and "locations=1" in d["reason"]
    copies = [_f("net", "cd~", m, file=f"scripts/variants/{h}.sh") for m, h in
              (("glm52", "alpha"), ("glmflash", "beta"), ("dsflash", "gamma"))]
    d = ap.decide(CAND, _g(members=[0, 1], evidence=[2]), dict(GOOD, same_problem=["F1"]), copies, set())
    assert d["action"] == "pending" and "locations=1" in d["reason"]
    spread = [_f("net", "x", m, file=f"{d}/s.sh") for m, d in (("glm52", "a"), ("glmflash", "b"), ("dsflash", "c"))]
    d = ap.decide(CAND, _g(members=[0, 1], evidence=[2]), dict(GOOD, same_problem=["F1"]), spread, set())
    assert d["action"] == "promote" and d["freq"] == (3, 1, 2, False)


@pytest.mark.parametrize("places", [[("net", "a/x.py"), ("net", "b/x.py"), ("net", "c/x.py")],
                                   [("a", "x.py"), ("b", "x.py")]])
def test_promoted_places_always_pass_catalog_gate(places):
    findings = [_f(p, "timeout", file=f) for p, f in places]
    verdict = dict(GOOD, fixed=["X1"])
    d = ap.decide(CAND, _g(members=range(len(findings)), fixed=[0]), verdict, findings, set())
    assert d["action"] == "promote"
    block, _ = ap.make_block("AP-999", CAND, verdict, d, [{"project": "net", "title": "fix"}])
    assert ap.gate_violations("## python\n\n" + block) == []


def test_rotated_findings_do_not_invent_directories_from_projects():
    d = ap.decide(dict(CAND, projects=1), _g(), GOOD, [], set())
    assert d["action"] == "pending" and "locations=0 projects=1" in d["reason"]


def test_project_groups_folds_subprojects(tmp_path):
    reg = tmp_path / "reg.json"
    reg.write_text(json.dumps({"projects": {
        "site": {"path": "d:/demo/site"}, "site-one": {"path": "d:/demo/site/one"},
        "site-two": {"path": "D:\\demo\\site\\two"}, "sitemap": {"path": "d:/demo/sitemap"}}}),
        encoding="utf-8")
    g = ap.project_groups(reg)
    assert g == {"site": "site", "site-one": "site", "site-two": "site", "sitemap": "sitemap"}
    assert ap.project_groups(tmp_path / "нет.json") == {}


def test_decide_counts_site_clones_as_one_project():
    clones = [_f(p, "цена", m, file="includes/price.php") for p, m in
              (("site-one", "glm52"), ("site-two", "glmflash"), ("site-three", "dsflash"))]
    groups = {"site-one": "site", "site-two": "site", "site-three": "site"}
    d = ap.decide(CAND, _g(members=[0, 1], evidence=[2]), dict(GOOD, same_problem=["F1"]), clones, set(), groups)
    assert d["action"] == "pending" and "projects=1" in d["reason"]
    assert ap.decide(CAND, _g(members=[0, 1], evidence=[2]), dict(GOOD, same_problem=["F1"]),
                     clones, set())["action"] == "promote"


def test_decide_reject_and_duplicate():
    findings = [_f("a", "1")]
    assert ap.decide(CAND, _g([0]), dict(GOOD, real=False), findings, set())["action"] == "reject"
    assert ap.decide(CAND, _g([0]), dict(GOOD, generalizable=False), findings, set())["action"] == "reject"
    d = ap.decide(CAND, _g([0]), dict(GOOD, duplicate_of="AP-004"), findings, {"AP-004"})
    assert d["action"] == "duplicate" and d["ap"] == "AP-004"
    assert ap.decide(CAND, _g([0]), dict(GOOD, duplicate_of="AP-777"), findings, {"AP-004"})["action"] == "pending"
    assert ap.decide(CAND, _g([0]), None, findings, set())["action"] == "pending"


def test_decide_holds_garbled_answer():
    findings = [_f("a", "1", "glm52"), _f("b", "2", "dsflash")]
    g = _g(members=[0], evidence=[1])
    for k, garbage in (("counterexample", "Литерал в单プロектном скрипте"), ("avoid", "memoизация"),
                       ("detect", "regex кавычекcing без \\r")):
        d = ap.decide(CAND, g, dict(GOOD, same_problem=["F1"], **{k: garbage}), findings, set())
        assert d["action"] == "pending" and "garbled" in d["reason"], k
    ok = dict(GOOD, same_problem=["F1"], detect="grep `os.replace` и UTF-8-строки, PHP-код")
    assert ap.decide(CAND, g, ok, findings, set())["action"] == "promote"


def test_make_block_drops_counterexample_with_prompt_labels():
    d = {"freq": (3, 2, 2, True), "conf": [_f("a", "1")], "fixed": []}
    block, _ = ap.make_block("AP-009", CAND, dict(GOOD, counterexample="F7 — другая ошибка"), d, [])
    assert "Counterexample" not in block
    block, _ = ap.make_block("AP-009", CAND, dict(GOOD, counterexample="timeout задан выше"), d, [])
    assert "**Counterexample:** timeout задан выше" in block


CATALOG = """# Catalog

## cross-cutting

### AP-001 · Старый паттерн [python,bash] [P2]
**Freq:** findings=5 projects=2 models=2 fixed=yes
**Symptom:** s
**Detect:** d
**Avoid:** a
**Example:** x.py:1
**Links:**

## python

### AP-002 · Питоновый [python] [P2]
**Freq:** findings=5 projects=2 models=2 fixed=yes
**Symptom:** s
**Detect:** d
**Avoid:** a
**Example:** x.py:1
**Links:**

## bash
"""


NOISE = [_f(f"p{i}", f"посторонняя находка номер {i}") for i in range(40)]


def _setup(tmp_path, monkeypatch, findings, cand_sig):
    findings = findings + NOISE
    monkeypatch.setattr(ap, "MIN_SCORE", 3.0)
    cands = tmp_path / "CANDIDATES.md"
    cands.write_text("# Anti-Pattern Candidates\n\n"
                     "- **Нет timeout у subprocess** [python] [P3] — findings=2 projects=2 models=? fixed=no · детект: subprocess.run без timeout\n"
                     "- **Опечатка cd~** [python] [P3] — findings=3 projects=1 models=? fixed=no · детект: cd~ без пробела\n"
                     "- **Атомарная запись** [python] [P3] — findings=2 projects=2 models=? fixed=no · детект: write_text без tmp\n",
                     encoding="utf-8")
    (tmp_path / "CATALOG.md").write_text(CATALOG, encoding="utf-8")
    monkeypatch.setattr(ap, "CANDIDATES_MD", cands)
    monkeypatch.setattr(ap, "CATALOG_MD", tmp_path / "CATALOG.md")
    monkeypatch.setattr(ap, "ARCHIVE_MD", tmp_path / "CANDIDATES-archive.md")
    monkeypatch.setattr(ap, "LOG_PATH", tmp_path / "autopromote.log")
    monkeypatch.setattr(ap, "PATTERNS_DIR", tmp_path)
    monkeypatch.setattr(sig, "CATALOG_SIG", tmp_path / "cat.json")
    monkeypatch.setattr(sig, "CANDIDATE_SIG", tmp_path / "cand.json")
    sig.save_signatures(tmp_path / "cat.json", {"AP-002": ["old"]})
    sig.save_signatures(tmp_path / "cand.json", cand_sig)
    monkeypatch.setattr(ap.extract, "collect", lambda logs_dir, since, **kwargs: findings)
    monkeypatch.setattr(ap.extract, "build_fixed_corpus", lambda: [
        {"source": "findings-git", "project": "sample", "title": "запись без tmp", "text": "write_text без tmp os.replace"},
        {"source": "findings-git", "project": "private1", "title": "секрет", "text": "write_text без tmp секрет"},
        {"source": "feedback", "project": "global", "title": "f", "text": "write_text без tmp"}]
        + [{"source": "incident", "project": "tools", "title": "t", "text": f"посторонний инцидент {i}"}
           for i in range(20)])
    monkeypatch.setattr(ap, "_allowed", lambda project: project != "private1")
    monkeypatch.setattr(ap, "project_groups", lambda path=None: {})
    built = []
    monkeypatch.setattr(ap, "build_catalog", lambda md, out: built.append(md))
    sent = []
    monkeypatch.setattr(ap, "notify", lambda text: sent.append(text) or True)
    return built, sent


def test_main_promotes_rejects_and_keeps_pending(tmp_path, monkeypatch):
    findings = [_f("a", "subprocess.run без timeout виснет", "glmflash"),
                _f("b", "subprocess.run без timeout зависает навсегда", "glm52"),
                _f("c", "subprocess.run вызван без timeout процесс виснет", "dsflash", file="c/run.py"),
                _f("n", "cd~ без пробела", "glmflash"), _f("n", "cd~ опечатка без пробела", "dsflash"),
                _f("n", "cd~ снова без пробела", "glmflash"),
                _f("d", "write_text без tmp обрыв оставит пустой файл", "glmflash"),
                _f("e", "write_text без tmp файл битый", "glm52")]
    h = [finding_hash(f) for f in findings]
    built, sent = _setup(tmp_path, monkeypatch, findings, {
        "Нет timeout у subprocess": h[0:2], "Опечатка cd~": h[3:6], "Атомарная запись": h[6:8]})
    prompts = []

    def fake_llm(prompt, timeout=600):
        prompts.append(prompt)
        verdicts = []
        for n in (1, 2, 3):
            block = prompt.split(f"=== C{n}: ")[1].split("\n=== ")[0]
            if block.startswith("Нет timeout"):
                f_id = next(line.split()[0] for line in block.splitlines() if "dsflash" in line)
                verdicts.append(dict(GOOD, id=f"C{n}", same_problem=[f_id], platforms=["python"],
                                     severity="P2", counterexample="timeout задан выше"))
            elif block.startswith("Опечатка"):
                verdicts.append(dict(GOOD, id=f"C{n}", generalizable=False, reason="одна опечатка"))
            else:
                verdicts.append(dict(GOOD, id=f"C{n}", reason="ждём"))
        return "Вот ответ: " + json.dumps({"verdicts": verdicts}, ensure_ascii=False) + " конец"

    assert ap.main([], llm=fake_llm) == 0
    assert len(prompts) == 1
    assert "private1" not in prompts[0] and "[feedback|" not in prompts[0]
    assert "AP-002 · Питоновый — d" in prompts[0]
    cat = (tmp_path / "CATALOG.md").read_text(encoding="utf-8")
    pats = {p["id"]: p for p in parse_catalog(cat)}
    assert pats["AP-003"]["title"] == "Внешний процесс без timeout"
    assert pats["AP-003"]["freq"] == {"findings": 3, "projects": 3, "models": 2, "fixed": False}
    assert pats["AP-003"]["status"] == "hypothesis"
    assert pats["AP-003"]["counterexample"] == "timeout задан выше"
    assert cat.index("### AP-003") < cat.index("## bash")
    assert ap.gate_violations(cat) == []
    cands = (tmp_path / "CANDIDATES.md").read_text(encoding="utf-8")
    assert "Нет timeout" not in cands and "Опечатка cd~" not in cands and "**Атомарная запись**" in cands
    arch = (tmp_path / "CANDIDATES-archive.md").read_text(encoding="utf-8")
    assert "**Опечатка cd~**" in arch and "одна опечатка" in arch
    cat_sig = sig.load_signatures(tmp_path / "cat.json")
    assert set(cat_sig["AP-003"]) == {h[0], h[1], h[2]}
    cand_sig = sig.load_signatures(tmp_path / "cand.json")
    assert "Нет timeout у subprocess" not in cand_sig and "Опечатка cd~" in cand_sig
    assert built and sent == []


def test_main_hints_nearest_catalog_pattern(tmp_path, monkeypatch):
    findings = [_f("d", "write_text без tmp обрыв оставит пустой файл"), _f("e", "write_text без tmp", "glm52"),
                _f("a", "subprocess.run без timeout виснет"), _f("b", "subprocess.run без timeout зависает", "dsflash")]
    _setup(tmp_path, monkeypatch, findings, {"Атомарная запись": [finding_hash(findings[0])]})
    noise = "".join(f"\n### AP-{10 + i:03d} · Посторонний паттерн {i} [python] [P3]\n"
                    f"**Freq:** findings=3 projects=2 models=2 fixed=yes\n**Symptom:** шум{i}\n"
                    f"**Detect:** слово{i}\n**Avoid:** a\n**Example:** x.py:1\n**Links:**\n" for i in range(30))
    near = ("\n### AP-003 · Неатомарная запись файла [python] [P2]\n"
            "**Freq:** findings=3 projects=2 models=2 fixed=yes\n**Symptom:** обрыв оставляет пустой файл\n"
            "**Detect:** write_text без tmp и os.replace\n**Avoid:** a\n**Example:** x.py:1\n**Links:**\n")
    (tmp_path / "CATALOG.md").write_text(CATALOG.replace("\n## bash", near + noise + "\n## bash"), encoding="utf-8")
    prompts = []
    assert ap.main([], llm=lambda p, t=600: prompts.append(p) or '{"verdicts": []}') == 0
    blocks = {b.split("\n", 1)[0]: b for b in prompts[0].split("=== C")[1:]}
    atomic = next(b for t, b in blocks.items() if "Атомарная запись" in t)
    other = next(b for t, b in blocks.items() if "Нет timeout" in t)
    assert "Similar catalog entries" in atomic and "AP-003 · Неатомарная запись файла" in atomic
    assert "Similar catalog entries" not in other


def test_main_fails_loudly_when_llm_is_down(tmp_path, monkeypatch):
    findings = [_f("a", "subprocess.run без timeout виснет"), _f("b", "subprocess.run без timeout зависает", "dsflash")]
    _, sent = _setup(tmp_path, monkeypatch, findings, {"Нет timeout у subprocess": [finding_hash(findings[0])]})
    before = (tmp_path / "CANDIDATES.md").read_text(encoding="utf-8")
    assert ap.main([], llm=lambda *a, **k: None) == 1
    assert (tmp_path / "CANDIDATES.md").read_text(encoding="utf-8") == before
    assert sent and "Model request failed" in sent[0]
