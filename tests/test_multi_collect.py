"""code-review-multi: что уходит провайдеру и что возвращается из ответа.

Контракты сбора файлов (какие пути вообще попадают в ревью), маскировки на
выходе (единственная точка — call_gateway) и разбора ответа модели.
"""
import json
import subprocess
import sys

import pytest

from conftest import _load

crm = _load("code_review_multi", "code-review-multi.py")


def _touch(p, text="x = 1\n"):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def test_scratch_and_report_data_are_not_code(tmp_path):
    """Keep generated reports out of the review corpus."""
    keep = [_touch(tmp_path / "app.py"),
            _touch(tmp_path / "_reports" / "_scripts" / "probe.py")]
    drop = [_touch(tmp_path / "_tmp" / "one_off.py"),
            _touch(tmp_path / "_reports" / "crawl-2026-09-11.json", "{}"),
            _touch(tmp_path / "_reports" / "_scripts" / "slice.json", "{}"),
            _touch(tmp_path / "_reports" / "page.html", "<p></p>")]
    assert [p for p in keep + drop if crm._passes_filter(p)] == keep


def test_collect_includes_macos_launchers_and_named_dockerfiles(tmp_path, monkeypatch):
    monkeypatch.setattr(crm, "VSC_ROOT", tmp_path)
    files = {
        "sample/agent/install.command": "#!/bin/bash\nexit 0\n",
        "sample/agent/macos/launcher.m": "@import Foundation;\n",
        "sample/agent/macos/sealed.m": "@import Foundation;\n",
        "sample/tools/project_chat_pdf.Dockerfile": "FROM scratch\n",
    }
    tracked = [_touch(tmp_path / path, content) for path, content in files.items()]
    monkeypatch.setattr(crm, "_git_tracked_paths", lambda target, result=None: tracked)

    assert dict(crm.collect_files(tmp_path / "sample")) == {p.split("/", 1)[1]: t for p, t in files.items()}


def test_walk_prunes_excluded_dirs_regardless_of_case(tmp_path):
    """Code-review 2026-10-03: на Windows `Node_Modules`, `.GIT`, `Venv` обходились
    целиком — сравнение с EXCLUDED_PARTS было точным."""
    app = _touch(tmp_path / "app.py")
    for d in ("Node_Modules", ".GIT", "Venv"):
        _touch(tmp_path / d / "lib.js")
    assert crm._walk_paths(tmp_path) == [app]


def test_filter_drops_excluded_dirs_regardless_of_case(tmp_path):
    """Через _passes_filter идут и пути из `git ls-files`, минуя обход: точное
    сравнение пропускало закоммиченные `Secrets/`, `.Claude/`, `Credentials/`
    во внешнюю LLM."""
    app = _touch(tmp_path / "app.py")
    drop = [_touch(tmp_path / d / "conf.py")
            for d in ("Secrets", "SECRETS", ".Claude", "Credentials")]
    assert [p for p in [app, *drop] if crm._passes_filter(p)] == [app]


def test_backup_is_excluded_only_lowercase(tmp_path):
    """`network/scripts/Backup/` — рабочие скрипты и ревьюятся; строчный `backup/`
    (n8n-дампы, копии старых скриптов) — нет. И в фильтре, и в обходе."""
    live = _touch(tmp_path / "Backup" / "backup_start.py")
    old = _touch(tmp_path / "Clear_files" / "backup" / "clear.py")
    assert [p for p in [live, old] if crm._passes_filter(p)] == [live]
    assert crm._walk_paths(tmp_path) == [live]


def test_underscore_backup_is_excluded(tmp_path):
    """network 24.07: `backup/` переименовали в `_backup/`, и авторевью снова стало
    заводить находки на архивные копии скриптов (`scripts/Backup/_backup/`)."""
    live = _touch(tmp_path / "Backup" / "backup_start.py")
    old = _touch(tmp_path / "Backup" / "_backup" / "backup_start.py")
    assert [p for p in [live, old] if crm._passes_filter(p)] == [live]
    assert crm._walk_paths(tmp_path) == [live]


def _registry(tmp_path, monkeypatch, projects):
    reg = tmp_path / "project-registry.json"
    reg.write_text(json.dumps({"projects": projects}), encoding="utf-8")
    monkeypatch.setattr(crm, "REGISTRY", reg)


def test_review_exclude_drops_paths_of_its_project_only(tmp_path, monkeypatch):
    """network 2026-10-07: шпаргалки `lib/other/`, `lib/0/` закрыты владельцем, а имена
    `other` и `0` в EXCLUDED_PARTS не внести — заденет каталоги других проектов."""
    net, video = tmp_path / "network", tmp_path / "video"
    _registry(tmp_path, monkeypatch, {
        "network": {"path": net.as_posix(), "review_exclude": ["lib/other/", "lib/0"]},
        "video": {"path": video.as_posix()}})
    keep = [_touch(net / "lib" / "install.sh"),
            _touch(net / "lib" / "0x" / "a.sh"),
            _touch(video / "lib" / "other" / "a.sh")]
    drop = [_touch(net / "lib" / "other" / "a.sh"),
            _touch(net / "lib" / "0" / "deep" / "b.sh")]
    assert [p for p in keep + drop if crm._passes_filter(p)] == keep


def test_review_exclude_accepts_file_masks(tmp_path, monkeypatch):
    """site 2026-10-11: разовые датированные скрипты `_reports/_scripts/*_ГГГГ-ММ-ДД.py`
    три партии подряд (31 + 21 + 15 находок) уходили в архив — отработали и повторно не
    запускаются. Каталогом их не исключить: рядом лежат переиспользуемые скрипты без даты."""
    site, other = tmp_path / "site", tmp_path / "other"
    mask = "_reports/_scripts/*_20[0-9][0-9]-[0-9][0-9]-[0-9][0-9].py"
    _registry(tmp_path, monkeypatch, {
        "site": {"path": site.as_posix(), "review_exclude": [mask, "_tmp/"]},
        "other": {"path": other.as_posix()}})
    keep = [_touch(site / "_reports" / "_scripts" / "b2b_first_touch_audit.py"),
            _touch(site / "_tools" / "probe_2026-09-11.py"),
            _touch(other / "_reports" / "_scripts" / "probe_2026-09-11.py")]
    drop = [_touch(site / "_reports" / "_scripts" / "calls_probe_2026-08-13.py"),
            _touch(site / "_tmp" / "a.py")]
    assert [p for p in keep + drop if crm._passes_filter(p)] == keep


def _archive(project_dir, entries):
    text = "# Findings archive — p\n\n" + "".join(
        f"## {title}\n" + (f"**Context:** {ctx}\n" if ctx else "")
        + f"**Status:** wontfix\n**Resolved:** {resolved}\n\n"
        for title, ctx, resolved in entries)
    (project_dir / "FINDINGS-archive.md").write_text(text, encoding="utf-8")


def test_denylist_collapses_mass_closures(tmp_path, monkeypatch):
    """network 2026-10-07: 762 закрытия несколькими формулировками (349 — одной)
    построчно съедали MAX_DENYLIST_CHARS, и точечные отказы до модели не доезжали."""
    _registry(tmp_path, monkeypatch, {})
    _archive(tmp_path, [("точечный отказ [P3]", None, "2026-10-08 — так задумано")]
             + [(f"находка {i} [P2]", f"auto-cron, file p/a{i}.py:1, category=bug",
                 f"2026-10-07 — шпаргалка,{' ' * (i + 1)}не исполняется ") for i in range(3)]
             + [("ещё отказ [P2]", None, "2026-09-02 — другое")])
    assert crm._archive_wontfix_titles(tmp_path) == [
        "точечный отказ [P3] — 2026-10-08 — так задумано",
        "записей: 3 — 2026-10-07 — шпаргалка, не исполняется",
        *[f"p/a{i}.py: находка {i} [P2]" for i in range(3)],
        "ещё отказ [P2] — 2026-09-02 — другое"]


def test_denylist_skips_entries_on_paths_not_scanned(tmp_path, monkeypatch):
    """Файл, который ревью не читает, модель не увидит — его отказ в промпте лишний."""
    net = tmp_path / "network"
    net.mkdir()
    monkeypatch.setattr(crm, "VSC_ROOT", tmp_path)
    _registry(tmp_path, monkeypatch, {
        "network": {"path": net.as_posix(), "review_exclude": ["lib/core/"]}})
    _archive(net, [
        ("от корня реестра", "auto-cron (provider=default), file network/lib/core/s.sh:1-40, category=security", "a"),
        ("от корня проекта", "auto-cron, файл `lib/core/s.sh:p28`, category=bug", "b"),
        ("архив", "auto-cron, file network/lib/_backup/VPS2.sh:3, category=bug", "c"),
        ("живой файл", "auto-cron, file network/lib/install.sh:3, category=bug", "d"),
        ("слово, не путь", "файл tests не найден", "e")])
    assert crm._archive_wontfix_titles(net) == [
        "network/lib/install.sh: живой файл — d", "слово, не путь — e"]


def test_denylist_names_the_file_of_an_auto_finding(tmp_path, monkeypatch):
    """Заголовок авто-находки — 60 знаков текста без пути: по нему ревьюер не узнаёт
    место, и прогон 2026-10-10 переоткрыл две находки, отклонённые неделей раньше.
    Путь из Context встаёт первым, дата и имя инструмента уходят."""
    _registry(tmp_path, monkeypatch, {})
    _archive(tmp_path, [(
        "2026-10-03 · code-review role:review: Неверный ключ сортировки дельты: ... [P3]",
        "auto-cron `WeeklyReview` (provider=default), file "
        "demo/cron/state/perf/snapshot.py:compare(), category=correctness",
        "2026-10-04 — ложное срабатывание")])
    assert crm._archive_wontfix_titles(tmp_path) == [
        "demo/cron/state/perf/snapshot.py: Неверный ключ сортировки дельты: ... [P3]"
        " — 2026-10-04 — ложное срабатывание"]


def test_denylist_lists_items_of_a_grouped_entry(tmp_path, monkeypatch):
    """widget 17.10: запись «23 находки … не подтвердились» держит пункты в теле, до
    ревьюера доходил один заголовок — прогон переоткрыл четыре отклонённых 11.10. Две такие
    записи с одной вводной в Resolved схлопывались в «записей: 2» без заголовков."""
    _registry(tmp_path, monkeypatch, {})
    (tmp_path / "FINDINGS-archive.md").write_text(
        "# Findings archive — p\n\n"
        "## 2026-10-11 · 2 находки не подтвердились [P3]\n"
        "**Resolved:** 2026-10-11 — wontfix по каждой:\n"
        "1. **`a/render.py`: `delta:+d` упадёт на float** — пишет только int.\n"
        "2. **`b/keys.py::live_keys`: пагинация** — намеренный контракт.\n"
        "**Status:** wontfix\n\n"
        "## Батч от 2026-10-10: 1 отклонённая\n\n"
        "**Status:** wontfix\n"
        "**Resolved:** 2026-10-11 — wontfix по каждой:\n\n"
        "1. **`c.sh`: heredoc [P1]** —\n"
        "   третий повтор, подстановку bash\n"
        "   повторно не разбирает.\n\n"
        "Отклонённые части исправленных находок: проза, не пункт.\n",
        encoding="utf-8")
    assert crm._archive_wontfix_titles(tmp_path) == [
        "2026-10-11 · 2 находки не подтвердились [P3] — 2026-10-11 — wontfix по каждой:",
        "`a/render.py`: `delta:+d` упадёт на float — пишет только int.",
        "`b/keys.py::live_keys`: пагинация — намеренный контракт.",
        "Батч от 2026-10-10: 1 отклонённая — 2026-10-11 — wontfix по каждой:",
        "`c.sh`: heredoc [P1] — третий повтор, подстановку bash повторно не разбирает."]


def test_backticks_inside_file_do_not_close_its_fence():
    """Code-review 2026-10-03: ``` внутри файла закрывал блок, и следующая
    FILE-секция читалась как продолжение кода предыдущего файла."""
    msg = crm.build_user_message([("a.py", 'DOC = """\n```\nx\n````\n"""'),
                                  ("b.py", "y = 1")])
    assert "\n`````\nDOC" in msg and '"""\n`````\n' in msg
    assert "===== FILE: b.py =====\n```\ny = 1\n```\n" in msg


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t",
                    "-c", "commit.gpgsign=false", *args],
                   cwd=repo, check=True, capture_output=True, timeout=30)


@pytest.mark.integration  # Real Git commands: measured 1.50 s on Windows.
def test_diff_mode_keeps_cyrillic_file_names(tmp_path, monkeypatch):
    """Без `-z` git отдаёт кириллицу как "\\320\\274…" — пути нет, файл выпадал молча."""
    _git(tmp_path, "init", "-q")
    _touch(tmp_path / "модуль.py")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "init")
    _touch(tmp_path / "модуль.py", "x = 2\n")        # изменён относительно HEAD
    _touch(tmp_path / "новый.py")                     # untracked
    monkeypatch.chdir(tmp_path)

    _, files = crm.collect_diff_files()

    assert sorted(rel.rsplit("/", 1)[-1] for rel, _ in files) == ["модуль.py", "новый.py"]


@pytest.mark.integration
def test_diff_without_head_includes_index_and_working_tree(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q")
    monkeypatch.chdir(tmp_path)
    assert crm.collect_diff_files()[1] == []

    _touch(tmp_path / "stage.py", "staged = True\n")
    _git(tmp_path, "add", "stage.py")
    _touch(tmp_path / "new.py", "untracked = True\n")
    _, files = crm.collect_diff_files()
    assert {rel.rsplit("/", 1)[-1]: content for rel, content in files} == {
        "stage.py": "staged = True\n",
        "new.py": "untracked = True\n",
    }


@pytest.mark.parametrize(("content", "finish", "rc", "count"), [
    ('{"findings": [{"file": "a.py", "description": "unexpected value", '
     '"suggestion": "validate input"}, {"file":', "stop", 2, 1),
    ("{}", "stop", 2, 0),
    ("[]", "length", 2, 0),
    ('{"findings": []}', "content_filter", 2, 0),
    ('{"findings": []}', "stop", 0, 0),
    ("[]", "stop", 0, 0),
])
def test_manual_diff_uses_response_completeness(
        tmp_path, monkeypatch, capsys, content, finish, rc, count):
    repo_rel = f"{'a' * 118}/{'b' * 118}/review-repo"
    repo_root = tmp_path / repo_rel
    monkeypatch.setattr(sys, "argv", ["code-review-multi.py", "default", "--diff"])
    monkeypatch.setattr(crm, "VSC_ROOT", tmp_path)
    monkeypatch.setattr(crm, "collect_diff_files", lambda _: (repo_root, [("a.py", "x = 1")]))
    monkeypatch.setattr(crm, "effective_system_prompt", lambda *args: "")
    monkeypatch.setattr(crm, "LOG_DIR", tmp_path)
    monkeypatch.setattr(crm, "call_gateway", lambda *args: {
        "elapsed_s": 0.1,
        "response": {"choices": [{"finish_reason": finish, "message": {"content": content}}]},
    })

    assert crm.main() == rc
    assert (" DONE " in capsys.readouterr().err) is (rc == 0)
    [log] = tmp_path.glob("multi-review_*.log")
    assert log.name.startswith("multi-review_default_review-repo_")
    payload = json.loads(log.read_text(encoding="utf-8"))
    assert payload["target"] == "review-repo"
    assert payload["complete"] is (rc == 0)
    parsed = payload["parsed"]
    assert len(parsed.get("findings", [])) == count
    if count:
        assert parsed["_partial"] is True


def test_ls_files_refusal_inside_repo_is_loud(tmp_path, monkeypatch):
    """dubious ownership под второй учёткой: раньше — молчаливый обход рабочей копии."""
    (tmp_path / ".git").mkdir()
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 128, "", "fatal: detected dubious ownership")

    monkeypatch.setattr(crm.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="dubious ownership"):
        crm._git_tracked_paths(tmp_path)
    assert calls[0][:3] == ["git", "-C", str(tmp_path)]
    assert "safe.directory=*" not in calls[0]


class _Resp:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, size=-1):
        return self._raw


def test_gateway_payload_is_masked_and_uses_callers_key(monkeypatch):
    """Both messages must be redacted before they reach the provider."""
    token = "123456789:" + "A" * 35                                  # secret-scan:allow
    wg = "option private_key '" + "W" * 42 + "A='"                   # secret-scan:allow
    sent, keys = {}, []

    def fake_urlopen(req, timeout=None):
        sent["body"] = req.data.decode("utf-8")
        return _Resp({"choices": [{"message": {"content": "[]"}}]})

    monkeypatch.setattr(crm.transport, "urlopen", fake_urlopen)
    monkeypatch.setattr(crm, "load_key", lambda name: keys.append(name) or "k")

    crm.call_gateway({"role": "review"}, "sys " + token, f"BOT={token}\n{wg}\n",
                     key_name="analysis")

    assert token not in sent["body"] and "W" * 42 not in sent["body"]
    assert "[REDACTED-TOKEN]" in sent["body"]
    assert "[REDACTED-KEY]" in sent["body"]
    assert keys == ["analysis"]


def test_gateway_payload_has_no_chat_template_tags(monkeypatch):
    """widget 03.10–24.10: модель цитировала <tool_call> из парсера agent-серверов,
    провайдер принимал цитату за вызов инструмента — пустой content, finish_reason=stop."""
    sent = {}

    def fake_urlopen(req, timeout=None):
        sent["body"] = json.loads(req.data.decode("utf-8"))
        return _Resp({"choices": [{"message": {"content": "[]"}}]})

    monkeypatch.setattr(crm.transport, "urlopen", fake_urlopen)
    monkeypatch.setattr(crm, "load_key", lambda name: "k")

    code = ('n = text.count("<tool_call>")\npattern = r"<tool_call>(.*?)</tool_call>"\n'
            '# <think>, </think>, <arg_key>, <arg_value>, <|user|>, <|endoftext|>\n')
    crm.call_gateway({"role": "review"}, "sys <think>", code)

    out = " ".join(m["content"] for m in sent["body"]["messages"])
    for tag in ("<tool_call>", "</tool_call>", "<think>", "</think>", "<arg_key>",
                "<arg_value>", "<|user|>", "<|endoftext|>"):
        assert tag not in out
    assert 'text.count("‹tool_call›")' in out and "‹|user|›" in out
    # Ревью 26.10 приняло подмену за код и завело ложную P2 на ASCII `<think>`.
    assert sent["body"]["messages"][0]["content"].endswith(crm.CHAT_TAG_NOTE)

    crm.call_gateway({"role": "review"}, "sys", "x = 1")
    assert crm.CHAT_TAG_NOTE not in sent["body"]["messages"][0]["content"]


def test_denylist_keeps_only_entries_on_files_of_the_part(tmp_path, monkeypatch):
    """radio 27.10: 639 записей архива, в лимит на весь проект влезала треть — остальные
    отклонённые находки модель не видела и заводила заново."""
    _registry(tmp_path, monkeypatch, {})
    _archive(tmp_path, [
        ("в части", "auto-cron, file p/src/a.py:3, category=bug", "a"),
        ("от корня проекта", "auto-cron, файл `src/b.py:1`, category=bug", "b"),
        ("другая часть", "auto-cron, file p/src/c.py:1, category=bug", "c"),
        ("без пути", None, "d")])
    assert crm._archive_wontfix_titles(tmp_path, ["p/src/a.py", "p/src/b.py"]) == [
        "p/src/a.py: в части — a", "src/b.py: от корня проекта — b", "без пути — d"]


def test_trailing_commas_do_not_lose_the_whole_answer():
    """work_helper 19.09 p4/p8: запятая после последнего поля — ноль находок вместо 9."""
    content = (
        '{\n  "summary": "s",\n  "findings": [\n'
        '    {\n      "file": "a.py",\n      "severity": "P2",\n'
        '      "evidence": "f(a, }) и g([1,])",\n    },\n'
        '    {\n      "file": "b.py",\n      "severity": "P3",\n    }\n  ],\n}\n'
    )
    parsed = crm.parse_findings(content)
    assert [f["file"] for f in parsed["findings"]] == ["a.py", "b.py"]
    # Запятая внутри строки — это код в evidence, её трогать нельзя.
    assert parsed["findings"][0]["evidence"] == "f(a, }) и g([1,])"


def test_trailing_comma_before_long_whitespace_is_removed_without_touching_strings():
    content = '{"findings": [{"file": "a.py", "evidence": "f(a, })",' + " \n\t" * 300 + '}],}'
    parsed = json.loads(crm._strip_trailing_commas(content))
    assert parsed["findings"] == [{"file": "a.py", "evidence": "f(a, })"}]


def test_log_name_has_no_drive_colon(tmp_path, monkeypatch):
    """14.10: цель `c:/workspace/…` дала лог `multi-review_default_c:_AI_…` — NTFS
    положил его в альтернативный поток пустого файла `multi-review_default_c`."""
    monkeypatch.setattr(crm, "VSC_ROOT", tmp_path)
    (tmp_path / "widget" / "web").mkdir(parents=True)
    absolute = (tmp_path / "widget" / "web").as_posix()
    assert crm.log_target_name(absolute) == "widget_web"
    assert crm.log_target_name("widget/web") == "widget_web"
    assert ":" not in crm.log_target_name("d:/elsewhere/repo")


def test_filter_matches_names_and_suffixes_regardless_of_case(tmp_path):
    """Code-review 2026-10-26: `.MCP.json` с токенами уходил во внешнюю LLM,
    а `Script.PS1` выпадал из ревью — имя и суффикс сравнивались точно."""
    keep = [_touch(tmp_path / "Script.PS1"), _touch(tmp_path / "App.PY")]
    drop = [_touch(tmp_path / ".MCP.json", "{}"), _touch(tmp_path / "Settings.json", "{}")]
    assert [p for p in keep + drop if crm._passes_filter(p)] == keep


def test_salvaged_findings_get_the_file_field_normalized():
    """Усечённый ответ: `file` с телом скрипта доезжал до seen-стора мимо нормализации."""
    content = ('{"summary": "s", "findings": [{"file": "a.py\\nimport os\\nos.system(1)", '
               '"severity": "P3"}, {"file": "b.py", "sev')
    parsed = crm.parse_findings(content)
    assert parsed["_partial"] and [f["file"] for f in parsed["findings"]] == ["a.py"]
