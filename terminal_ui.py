"""Optional keyboard-driven terminal client. All effects go through the public CLI."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import review_config as config
from review_runtime import current
from workflow import crm, digest, history, load_run
from local_reports import queue_rows, render


def tr(en, ru):
    return ru if current().ru else en


def key():
    if os.name == "nt":
        import msvcrt
        c = msvcrt.getwch()
        if c in ("\x00", "\xe0"):
            return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(msvcrt.getwch(), "")
        return c
    import select
    import termios
    import tty
    old = termios.tcgetattr(sys.stdin)
    try:
        tty.setraw(sys.stdin)
        c = os.read(sys.stdin.fileno(), 1)
        if not c:
            raise EOFError
        if c == b"\x1b" and select.select([sys.stdin], [], [], 0.06)[0]:
            return {b"[A": "up", b"[B": "down", b"[C": "right", b"[D": "left"}.get(
                os.read(sys.stdin.fileno(), 2), "")
        return c.decode("utf-8", "ignore")
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)


def clean(text):
    value = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", str(text))
    if getattr(current(), "ascii_output", False):
        return value.replace("·", "|").replace("—", "-").encode("ascii", "replace").decode()
    return value


def wrapped(text, width):
    return [s for line in clean(text).splitlines() for s in (textwrap.wrap(line, width) or [""])]


def source(row, run):
    name = row.get("project") or next(iter(run["projects"]), None)
    project = run["projects"].get(name, {})
    label = row["file"]
    if label not in project.get("versions", {}):
        return tr("Unavailable source", "Исходник недоступен")
    root = Path(project["root"])
    index = project.get("source", {}).get(label) == "index" or label.endswith(" [index]")
    path = root / (label.removesuffix(" [index]") if index else label)
    cpp = run.get("invocation", {}).get("cpp", False)
    try:
        if index:
            from review_inputs import run_git
            ref = ":" + path.relative_to(root).as_posix()
            raw = run_git(root, "cat-file", "blob", ref, check=True, decode_stdout=None).stdout
        else:
            raw = None
        if not crm._passes_filter(path, root=root, blob=raw, cpp_enabled=cpp):
            return tr("Unavailable source", "Исходник недоступен")
        text = crm._decode(raw) if index else crm._read_text(path)
    except (OSError, ValueError, subprocess.SubprocessError):
        return tr("Unavailable source", "Исходник недоступен")
    if not text or digest(text) != project["versions"][label]:
        return tr("Version changed or index differs", "Версия изменилась или индекс отличается")
    from panalysis.engine import _source_fragment
    return _source_fragment({label: text}, label, row.get("lines"), 6)


def copy_path(value):
    cmd = ["clip.exe"] if os.name == "nt" else next(([tool] for tool in ("pbcopy", "wl-copy") if shutil.which(tool)), None)
    if cmd:
        try:
            subprocess.run(cmd, input=value, encoding="utf-16le" if os.name == "nt" else "utf-8",
                           check=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return tr("Clipboard unavailable", "Буфер обмена недоступен") + " · " + value
    return value


def resume_options(invocation, command, root):
    args = []
    if command == "review":
        if invocation.get("staged"):
            args.append("--staged")
        elif invocation.get("diff") is not None:
            args += ["--diff=" + invocation["diff"]]
        else:
            args.append(root)
        args += ["--passes", *invocation.get("passes", ["general"])]
    elif command == "analyze":
        args.append(root)
    for name in ("cpp", "changed_lines", "plan", "write", "no_verify", "archives", "fail_on_secret"):
        if invocation.get(name):
            args.append("--" + name.replace("_", "-"))
    for name in ("part", "part_size", "verify_model", "document", "test_file"):
        value = invocation.get(name)
        for v in value if isinstance(value, list) else [value]:
            if v is not None:
                args.extend(["--" + name.replace("_", "-"), str(v)])
    return args


class Terminal:
    def __init__(self, args):
        self.theme = args.theme
        self.ascii = args.ascii
        current().ascii_output = args.ascii
        self.path = str(Path.cwd())
        self.model = current().MODELS[config.MODEL]["role"]
        self.lang = getattr(current(), "language", "en")
        self.base = ""
        self.mode = "folder"
        self.limit = 10
        self.style = ""
        if self.theme != "mono" and "NO_COLOR" not in os.environ:
            self.style = {"dark": "\033[48;2;23;35;54m\033[38;2;244;248;255m",
                          "light": "\033[48;2;244;248;255m\033[38;2;23;35;54m"}.get(args.theme, "")

    def color(self, value, kind="focus"):
        value = clean(value)
        if self.ascii:
            value = value.encode("ascii", "replace").decode()
        if self.theme == "mono" or "NO_COLOR" in os.environ:
            return value
        light = self.theme == "light"
        palette = {"focus": "165;59;21" if light else "255;149;110",
                   "P1": "172;20;36" if light else "255;105;111",
                   "P2": "132;81;0" if light else "255;201;83",
                   "P3": "0;87;134" if light else "116;203;255"}
        return f"\033[38;2;{palette[kind]}m{value}\033[0m" + self.style

    def screen(self, title, labels, position=0, detail=None):
        if not labels:
            self.view(title, tr("Empty", "Нет записей"))
            return None
        query = ""
        details = False
        while True:
            width, height = shutil.get_terminal_size((80, 24))
            width, size = max(24, width-1), max(1, height-7)
            choices = [i for i, x in enumerate(labels) if query.casefold() in x.casefold()]
            if not choices:
                query = ""
                continue
            if position not in choices:
                position = choices[0]
            current = choices.index(position)
            start = max(0, current - size//2)
            split = bool(detail and width >= 100 and not details)
            if detail and details:
                self.view(title, detail(position))
                details = False
                continue
            col = width//2 if split else width
            left = []
            for i in choices[start:start+size]:
                title_line = clean(labels[i]).replace("\n", " ")
                left.append((i, ("> " if position == i else "  ") + textwrap.shorten(
                    title_line, max(8, col-3), placeholder="...") if " " in title_line else
                    ("> " if position == i else "  ") + title_line[:col-3]))
            right = wrapped(detail(position), width-col-2) if split else []
            print(self.style + "\033[2J\033[H" + self.color(f"Code Review | {title} | {self.model}"[:width]))
            print(clean(self.path)[-width:])
            for n in range(size):
                index, line = left[n] if n < len(left) else (-1, "")
                line = line.ljust(col)
                kind = re.search(r"\bP[123]\b", line)
                if kind:
                    line = self.color(line, kind[0])
                elif index == position:
                    line = self.color(line)
                print(line + ("| " + right[n] if n < len(right) else ""))
            print(clean(labels[position])[-width:])
            print(self.color(tr("Up/Down  Tab  Enter open  Esc back  / search  ? help",
                                "Вверх/вниз  Tab  Enter открыть  Esc назад  / поиск  ? помощь")))
            c = key()
            if c in ("q", "\x1b", "left", "\x03"):
                return None
            if c in ("\r", "\n", "right"):
                return position
            if c == "\t" and detail:
                details = True
            elif c in ("down", "j", "\t", "up", "k"):
                position = choices[(current + (-1 if c in ("up", "k") else 1)) % len(choices)]
            if c == "/":
                query = input("/ ")
            if c == "?":
                self.view(title, tr("Use arrows or j/k. Tab moves focus. Enter opens. Esc returns. "
                                    "Only Send contacts a model. Apply writes the selected journals.",
                                    "Стрелки или j/k перемещают выбор. Tab меняет фокус. Enter открывает. Esc возвращает. "
                                    "Модель вызывается при отправке. Применение меняет выбранные журналы."))

    def view(self, title, body):
        offset = 0
        while True:
            width, height = shutil.get_terminal_size((80, 24))
            rows = wrapped(body, max(15, width-2))
            size = max(1, height-4)
            offset = min(max(0, offset), max(0, len(rows)-size))
            print(self.style + "\033[2J\033[H" + self.color(title[:width-1]))
            for line in rows[offset:offset+size]:
                print(line if not self.ascii else line.encode("ascii", "replace").decode())
            print(self.color(tr("Up/Down scroll   Enter/Esc back", "Вверх/вниз прокрутка   Enter/Esc назад")))
            c = key()
            if c in ("\r", "\n", "\x1b", "q", "left", "\x03"):
                return
            offset += -1 if c in ("up", "k") else 1

    def run(self, args):
        cmd = [sys.executable, str(Path(__file__).with_name("review.py")),
               "--lang", "ru" if current().ru else "en", "--model-lang", self.lang, *args]
        env = dict(os.environ, CODE_REVIEW_MODEL=self.model, CODE_REVIEW_HOME=str(current().HOME))
        if current().REGISTRY.exists():
            env["CODE_REVIEW_REGISTRY"] = str(current().REGISTRY)
        result = subprocess.run(cmd, cwd=self.path if Path(self.path).is_dir() else None,
                                env=env, encoding="utf-8", capture_output=True, timeout=3600)
        if not result.stdout:
            self.view(" ".join(args), result.stderr or tr("No results", "Нет результатов"))
            return {}
        try:
            return json.loads(result.stdout)
        except ValueError:
            self.view(" ".join(args), result.stdout)
            return {}

    def cards(self, run):
        from local_reports import rows_for
        rows = rows_for(run)
        pos = 0
        while rows:
            def detail(i):
                f = rows[i]
                return "\n".join([f"{f['file']}:{f.get('lines','-')}", source(f, run),
                                  *[str(f[k]) for k in ("description", "suggestion", "reason") if k in f]])
            labels = [f"{f.get('severity','P3')} {f['file']} {f.get('verification','')} {f['description']}" for f in rows]
            pos = self.screen(tr("Findings", "Замечания"), labels, pos, detail)
            if pos is None:
                return
            while True:
                choice = self.screen(labels[pos][:55], [tr("Show context", "Показать контекст"),
                    tr("Copy location", "Скопировать путь со строкой"), tr("Next", "Следующее")])
                if choice is None:
                    break
                if choice == 0:
                    self.view(labels[pos][:50], detail(pos))
                elif choice == 1:
                    f = rows[pos]
                    self.view("Path", copy_path(f"{f['file']}:{f.get('lines','-')}"))
                else:
                    pos = (pos+1) % len(rows)

    def report(self, run):
        result = run["result"]
        while True:
            labels = [tr("Summary", "Сводка"), tr("Findings", "Замечания"), tr("Manual decisions", "Ручная оценка")]
            if run.get("plan"):
                labels.append(tr("Write to project", "Записать в проект"))
            if result.get("coverage"):
                labels.append(tr("Queue", "Очередь"))
            choice = self.screen(run["status"] + " | " + run["id"][:8], labels)
            if choice is None:
                return
            if choice == 0:
                self.view(run["status"], render(result, run["exit"], current().ru))
            elif choice == 1:
                self.cards(run)
            elif choice == 2:
                queue = self.run(["judge", run["id"]])
                i = self.screen(labels[choice], [x["finding"]["description"] for x in queue])
                if i is not None:
                    self.view(labels[choice], json.dumps(queue[i], ensure_ascii=False, indent=2))
                    v = self.screen(labels[choice], [tr("Confirm", "Подтвердить"), tr("Reject", "Отклонить"),
                                                      tr("Reproduce", "Нужно воспроизведение")])
                    if v is not None:
                        reason = input(tr("Reason > ", "Обоснование > "))
                        if reason:
                            self.run(["judge", run["id"], "--item", str(i+1), "--decision",
                                      ("confirm", "reject", "reproduce")[v], "--reason", reason])
            elif run.get("plan") and choice == 3:
                names = sorted({p["project"] for p in run["plan"]})
                n = self.screen(labels[choice], names)
                if n is not None:
                    self.view(names[n], "\n".join(p["diff"] for p in run["plan"] if p["project"] == names[n]))
                    if self.screen(names[n], [tr("Cancel", "Отмена"), tr("Apply selected", "Применить выбранное")]) == 1:
                        self.run(["apply", run["id"], "--select", names[n]])
            else:
                cov = result["coverage"]
                attention = False
                while True:
                    names = [name for name, p in cov["projects"].items() if not attention or p["status"] != "done" or p["missing"]]
                    i = self.screen(labels[choice], [tr("Toggle attention only", "Только требующие внимания")] +
                                    queue_rows(cov, current().ru, attention)[1:])
                    if i is None:
                        break
                    if i == 0:
                        attention = not attention
                    else:
                        name = names[i-1]
                        project = cov["projects"][name]
                        detail = (f"{tr('Reviewed now','Проверено сейчас')}  {project['reviewed_now']}\n"
                                  f"{tr('Carried','Подтверждено ранее')}  {project['previous']}\n"
                                  f"{tr('Waiting','Ожидает ответа')}  {len(project['missing'])}\n"
                                  + "\n".join(project["missing"]))
                        self.view(name, detail)

    def request(self, command, resume=None, invocation=None):
        while True:
            args = [command, "--max-requests", str(self.limit), "--format", "json"]
            if invocation:
                args.extend(resume_options(invocation, command, self.path))
            elif command == "review":
                args += {"folder": [self.path], "index": ["--staged"], "working": ["--diff"],
                         "branch": ["--diff", self.base]}[self.mode]
            elif command == "analyze":
                args += [self.path, "--plan"]
            else:
                args += ["--plan"]
            args += resume or []
            choice = self.screen(" ".join(args), [tr("Preview selection", "Проверить выборку"),
                                   tr("Change scope", "Изменить область"), tr("Back", "Назад")])
            if choice != 0:
                if choice != 1:
                    return
                self.path = str(Path(input(tr("Directory > ", "Каталог > ")) or self.path).resolve())
                if command == "review":
                    i = self.screen("Git", [tr("Directory", "Каталог"), tr("Staged", "Индекс"),
                        tr("Working tree + index", "Рабочая копия и индекс"), tr("Branch vs base", "Ветка от базы")])
                    if i is not None:
                        self.mode = ("folder", "index", "working", "branch")[i]
                        if self.mode == "branch":
                            self.base = input("BASE > ")
                continue
            data = self.run(args + ["--dry-run"])
            if not data or not data.get("preview_id"):
                return
            self.view(command, render(data, 0, current().ru))
            n = sum(len(p["files"]) for p in data["projects"].values())
            docs = sum(len(p["documents"]) for p in data["projects"].values())
            while True:
                enabled = (data["initial_requests"] or resume) and data["server"] and data["model"]
                send = (tr("Send", "Отправить") + f" {n} + {docs} | {data['server']}") if enabled else (
                    tr("Configure the server and model", "Настройте сервер и модель") if n else
                    tr("No eligible files", "Нет подходящих файлов"))
                action = self.screen(command, [tr("Exclusions", "Исключения"), tr("Inspect messages", "Текст запроса"), send])
                if action is None:
                    break
                if action == 2 and enabled:
                    result = self.run(args + ["--confirm", data["preview_id"]])
                    if result.get("record_id"):
                        self.report(load_run(result["record_id"]))
                    return
                option = "--show-request" if action == 1 else "--explain-selection"
                self.view(command, json.dumps(self.run(args + [option]), ensure_ascii=False, indent=2))

    def rules(self):
        data = self.run(["patterns", "inspect"])
        if not data:
            return
        tab = self.screen(tr("Patterns","Правила"), [tr("Candidates", "Кандидаты"), tr("Hypotheses", "Гипотезы"),
            tr("Verified", "Подтверждённые"), tr("Archive", "Архив"), tr("Check fixes", "Сверить исправление"),
            tr("Build checklist", "Собрать список")])
        if tab is None:
            return
        if tab == 5:
            self.run(["patterns", "build"])
            return
        if tab == 3:
            self.view(tr("Archive","Архив"), data["archive"] + json.dumps(data["decisions"], ensure_ascii=False))
            return
        items = data["candidates"] if tab == 0 else data["fixes"] if tab == 4 else [
            p for p in data["rules"] if p["status"] == ("verified" if tab == 2 else "hypothesis")]
        i = self.screen(tr("Patterns","Правила"), [x["title"] for x in items])
        if i is None:
            return
        item = items[i]
        self.view(item["title"], json.dumps(item, ensure_ascii=False, indent=2))
        if tab == 4:
            if self.screen("Git", [tr("Back", "Назад"), tr("I verified the fix", "Исправление проверено")]) == 1:
                self.run(["patterns", "confirm-fix", item["id"]])
            return
        acts = ["reject"] if tab == 0 else ["reject", "hypothesis", "verify"]
        v = self.screen(tr("Patterns","Правила"), [tr("Reject", "Отклонить"), tr("Keep hypothesis", "Оставить гипотезой"),
                                     tr("Verify", "Подтвердить")][:len(acts)])
        if v is not None:
            reason = input(tr("Reason > ", "Обоснование > "))
            if reason:
                self.run(["patterns", "decide", item.get("key") or item["id"], acts[v], "--reason", reason])

    def start(self):
        while True:
            choice = self.screen(tr("Menu","Меню"), [tr("Review", "Ревью"), tr("Project analysis", "Анализ проекта"),
                tr("Batch", "Пакетная проверка"), tr("Patterns", "Правила"), tr("History", "История"),
                tr("Settings", "Настройки"), tr("Help", "Помощь")])
            if choice is None:
                return
            if choice < 3:
                self.request(("review", "analyze", "batch")[choice])
            elif choice == 3:
                self.rules()
            elif choice == 4:
                runs = list(history())
                i = self.screen(tr("History","История"), [f"{r['started']} {r['command']} {r['status']} {r['model']}" for r in runs])
                if i is not None:
                    r = runs[i]
                    options = [tr("Open", "Открыть"), tr("Refresh", "Обновить")]
                    if not r["complete"]:
                        options.append(tr("Continue", "Продолжить"))
                    if r["command"] == "batch":
                        options.append(tr("Check gaps", "Проверить пропуски"))
                    action = self.screen(r["id"], options)
                    if action == 0:
                        self.report(r)
                    elif action == 1:
                        self.view("Status", json.dumps(self.run(["status"]), ensure_ascii=False, indent=2))
                    elif action is not None:
                        if r["projects"]:
                            self.path = next(iter(r["projects"].values()))["root"]
                        extra = ["--resume", r["id"]] if r["command"] == "review" else [
                            "--repair" if r["command"] == "batch" and action == len(options)-1 else "--resume"]
                        invocation = r.get("invocation", {})
                        self.lang = invocation.get("model_lang") or invocation.get("lang") or self.lang
                        self.model = r["model"]
                        self.limit = invocation.get("max_requests") or self.limit
                        self.request(r["command"], extra, invocation)
            elif choice == 5:
                self.model = input(tr("Model > ", "Модель > ")) or self.model
                self.lang = "ru" if input("ru/en > ") == "ru" else "en"
                limit = input(tr("Request limit > ", "Лимит запросов > "))
                if limit.isdecimal() and int(limit) > 0:
                    self.limit = int(limit)
            else:
                self.view(tr("Help","Помощь"), tr("Preview is local. Send uses the displayed server. Journal changes require Apply.",
                                     "Предпросмотр локальный. Отправка идёт на показанный сервер. Журналы меняет применение."))


def main(argv):
    from review import parse_args
    args = argv if isinstance(argv, argparse.Namespace) else parse_args(["ui", *argv])
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print(tr("Use an interactive terminal or review --dry-run.", "Откройте терминал или используйте review --dry-run."))
        return 0
    if args.ascii:
        current().ru = False
    try:
        Terminal(args).start()
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        print("\033[0m")
    return 0
