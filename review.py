#!/usr/bin/env python3
"""Command-line entry point for the standalone reviewer."""
import argparse
import json
import re
from pathlib import Path
from review_runtime import RuntimeConfig, current
import sys


def interface_language(argv):
    lang = "en"
    for i, flag in enumerate(argv):
        if flag == "--":
            break
        if flag.startswith("--lang="):
            lang = flag.split("=", 1)[1]
        elif flag == "--lang" and i + 1 < len(argv):
            lang = argv[i+1]
    return lang


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def parse_args(argv):
    ru = interface_language(argv) == "ru"
    def tr(en, russian):
        return russian if ru else en

    original = argparse._
    if ru:
        messages = {"options": "параметры", "positional arguments": "аргументы",
                    "usage: ": "вызов ", "show this help message and exit": "показать справку и выйти",
                    "error: ": "ошибка ", "the following arguments are required: %s": "нужны аргументы %s",
                    "unrecognized arguments: %s": "неизвестные параметры %s"}
        argparse._ = lambda msg: messages.get(msg, msg)
    parser = argparse.ArgumentParser(prog="review.py", allow_abbrev=False,
        description=tr("Review code using a Chat Completions endpoint.", "Ревью кода через Chat Completions."),
        epilog="python review.py --home ../private review . --dry-run")
    parser.add_argument("--registry", type=Path, help=tr("JSON registry", "Реестр проектов JSON"))
    parser.add_argument("--home", type=Path, help=tr("Private state directory", "Каталог данных"))
    parser.add_argument("--lang", choices=["ru", "en"], default="en", help=tr("Interface language", "Язык интерфейса"))
    parser.add_argument("--model-lang", choices=["ru", "en"], help=tr("Model prose", "Язык ответа модели"))
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in [
        ("review", tr("Review a directory or Git changes", "Проверка каталога или изменений Git")),
        ("analyze", tr("Compare code with project documents", "Сопоставление кода и документов")),
        ("batch", tr("Review the project registry", "Пакетная проверка проектов"))]:
        p = commands.add_parser(name, help=description, allow_abbrev=False,
            description=description + tr(". Sends code and saves private results unless previewed.",
                                          ". Отправляет код и сохраняет результат. Предпросмотр работает локально."),
            epilog=f"python review.py --home ../private {name} " + ("" if name == "batch" else ". ") + "--dry-run")
        p.add_argument("--dry-run", action="store_true", help=tr("Offline preview", "Локальный предпросмотр"))
        p.add_argument("--show-request", action="store_true", help=tr("Preview masked messages", "Показать текст после маскирования"))
        p.add_argument("--save-preview", action="store_true", help=tr("Save only input hashes", "Сохранить отпечатки входов"))
        p.add_argument("--confirm", metavar="ID", help=tr("Require matching preview", "Сверить состав с просмотром"))
        p.add_argument("--explain-selection", nargs="?", const="", metavar="FILE", help=tr("Explain exclusions", "Причины исключения"))
        p.add_argument("--explain-file", dest="explain_selection", metavar="FILE",
                       help=tr("Explain one file", "Объяснить отбор файла"))
        p.add_argument("--cpp", action="store_true", help=tr("Include C/C++ and headers", "Включить C/C++ и заголовки"))
        p.add_argument("--max-requests", type=positive, help=tr("HTTP attempts including retries", "Предел всех запросов"))
        p.add_argument("--part-size", type=positive, help=tr("Source character limit", "Предел символов кода"))
        p.add_argument("--format", choices=("text", "ci", "json", "sarif"))
        p.add_argument("--on-empty", choices=("fail", "allow"), default="allow")
        p.add_argument("--archives", action="store_true", help=tr("Include prior decisions", "Учитывать решения из архивов"))
        p.add_argument("--fail-on-secret", action="store_true", help=tr("Block sends on redaction", "Не отправлять при обнаружении секретов"))
        p.add_argument("--fail-on", choices=("P1", "P2", "P3"), help=tr("Severity exit threshold", "Порог приоритета"))
        p.add_argument("--incomplete", choices=("fail", "allow"), help=tr("Incomplete run policy", "Политика неполного ответа"))
        p.set_defaults(plan=False, verify_model=None, document=[], test_file=[], no_verify=False)
        if name == "review":
            p.add_argument("path", nargs="?", help=tr("Source directory", "Каталог исходников"))
            scope = p.add_mutually_exclusive_group()
            scope.add_argument("--diff", nargs="?", const="", metavar="BASE", help=tr("Index and working tree", "Индекс и рабочая копия"))
            scope.add_argument("--staged", action="store_true", help=tr("Only staged blobs", "Только содержимое индекса"))
            p.add_argument("--changed-lines", action="store_true", help=tr("Include changed ranges", "Показать изменённые строки"))
            p.add_argument("--part", help="N/M")
            p.add_argument("--verify-model", help=tr("Check disputed findings at the same endpoint", "Проверить спорные выводы на том же сервере"))
            p.add_argument("--passes", nargs="+", choices=("general", "correctness", "data", "requirements"), default=["general"])
            p.add_argument("--resume", metavar="ID", help=tr("Reuse completed responses", "Использовать готовые ответы"))
        else:
            p.add_argument("--plan", action="store_true", help=tr("Preview journal changes, no project writes", "План изменений без записи в проект"))
            if name == "analyze":
                p.add_argument("target", help=tr("Directory or registry name", "Каталог или имя из реестра"))
                p.add_argument("--test-file", action="append", help=tr("Explicit test evidence", "Явно выбранный тест"))
                p.add_argument("--document", action="append", metavar="FILE.md#SECTION", help=tr("Add a document or section", "Добавить документ или раздел"))
                p.add_argument("--write", action="store_true", help=tr("Write eligible journals", "Обновить разрешённые журналы"))
                p.add_argument("--resume", action="store_true", help=tr("Retry missing answers", "Продолжить анализ"))
                p.add_argument("--no-verify", action="store_true", help=tr("Skip logic checks", "Пропустить перепроверку"))
                p.add_argument("--verify-model", help=tr("Verifier at the same endpoint", "Проверяющая модель на том же сервере"))
            else:
                mode = p.add_mutually_exclusive_group()
                mode.add_argument("--resume", action="store_true", help=tr("Retry paused queue", "Продолжить очередь после паузы"))
                mode.add_argument("--repair", action="store_true", help=tr("Verify proofs and fill gaps", "Проверить пропуски"))
                p.add_argument("--wait-for-pause", action="store_true", help=tr("Wait for a retry window", "Дождаться повтора"))
    patterns = commands.add_parser("patterns", help=tr("Manage the checklist", "Каталог правил"))
    ops = patterns.add_subparsers(dest="action", required=True)
    ops.add_parser("build")
    for action, days in (("extract", 60), ("refresh", 90), ("promote", 180)):
        sub = ops.add_parser(action, allow_abbrev=False)
        sub.add_argument("--since", type=int, default=days)
        if action != "extract":
            sub.set_defaults(explain_selection=None, save_preview=False, verify_model=None, plan=False)
            sub.add_argument("--dry-run", action="store_true")
            sub.add_argument("--show-request", action="store_true")
            sub.add_argument("--confirm")
            sub.add_argument("--max-requests", type=positive)
    ops.add_parser("inspect")
    ops.add_parser("confirm-fix").add_argument("id")
    decide = ops.add_parser("decide")
    decide.add_argument("id")
    decide.add_argument("decision", choices=("reject", "hypothesis", "verify"))
    decide.add_argument("--reason", required=True)
    revoke = ops.add_parser("revoke")
    revoke.add_argument("project")
    revoke.add_argument("--apply", action="store_true")
    score = ops.add_parser("evaluate")
    score.add_argument("samples", type=Path)
    score.add_argument("versions", nargs="+", type=Path)
    for name, en, russian in [
        ("doctor", "Check local configuration", "Проверка настроек"), ("ui", "Interactive terminal", "Меню терминала"),
        ("history", "List local reports", "История"), ("status", "Inspect a run", "Состояние"),
        ("compare", "Compare two local runs", "Сравнение запусков"), ("reparse", "Parse a saved reply", "Повторный разбор"),
        ("apply", "Apply selected journal changes", "Запись по плану"), ("judge", "Record a manual decision", "Ручная оценка"),
        ("demo", "Offline Amber Bay walkthrough", "Учебный пример Amber Bay")]:
        p = commands.add_parser(name, help=tr(en, russian), allow_abbrev=False)
        if name == "ui":
            p.add_argument("--theme", choices=("system", "dark", "light", "mono"), default="system")
            p.add_argument("--ascii", action="store_true")
        elif name == "demo":
            from demo import STEPS
            p.add_argument("step", choices=STEPS)
        else:
            if name not in ("history", "doctor"):
                p.add_argument("id", nargs="?" if name == "status" else None)
            if name == "reparse":
                p.add_argument("--part", type=positive, default=1)
                p.add_argument("--project")
            elif name == "compare":
                p.add_argument("current")
            elif name == "apply":
                p.add_argument("--select", action="append", metavar="PROJECT")
            elif name == "judge":
                p.add_argument("--item", type=positive)
                p.add_argument("--decision", choices=("confirm", "reject", "reproduce"))
                p.add_argument("--reason")
            if name == "history":
                p.add_argument("--limit", type=positive)
            p.add_argument("--format", choices=("text", "json"), default="json")
    argv = list(argv)
    for i, flag in enumerate(argv[:-1]):
        if flag == "--explain-selection" and (Path(argv[i+1]).expanduser().is_dir() or (
                i and argv[i-1] in ("review", "analyze") and not Path(argv[i+1]).is_file())):
            argv[i] = "--explain-selection="
    try:
        args = parser.parse_args(argv)
        if args.command == "review":
            if (args.staged or args.diff is not None) and (args.path or args.part):
                parser.error("--diff / --staged use the current repository, omit path and --part")
            if args.part and not re.fullmatch(r"[1-9]\d*/[1-9]\d*", args.part):
                parser.error("--part N/M")
            args.passes = list(dict.fromkeys(args.passes))
        if args.command == "analyze" and args.write and args.plan:
            parser.error("Choose --plan or --write")
        if args.command == "batch" and args.wait_for_pause and not args.resume:
            parser.error("--wait-for-pause requires --resume")
        if getattr(args, "confirm", None) is not None and not re.fullmatch("[a-f0-9]{64}", args.confirm):
            raise ValueError("Invalid preview ID")
        return args
    finally:
        argparse._ = original


def pattern_args(operation, argv):
    if isinstance(argv, argparse.Namespace):
        return argv
    return parse_args(["patterns", *([operation] if operation else []), *(sys.argv[1:] if argv is None else argv)])


def run_pattern(args, runtime):
    from patterns import autopromote, catalog_build, extract, manage, refresh
    import review_config as config
    with runtime.activate():
        if args.action in ("refresh", "promote"):
            config.read_projects()
        runner = {"build": catalog_build, "extract": extract, "refresh": refresh,
                  "promote": autopromote}.get(args.action, manage)
        return runner.main(args)


def run(args, runtime):
    import review_config as config
    from workflow import Session, RunOutcome
    if args.command == "analyze":
        from project_analysis import run_analysis
    if args.command == "batch":
        from review_batch import run_batch
    with runtime.activate() as context:
        config.read_projects(optional=True)
        session = context.session = Session(args, runtime)
        context.preview = session.dry
        if args.command == "review":
            code = session.review()
        elif args.command == "analyze":
            code = run_analysis(args)
        else:
            code = run_batch(args)
        return RunOutcome.from_session(session, code)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = parse_args(sys.argv[1:] if argv is None else argv)
    runtime = RuntimeConfig.from_env(args)
    command = args.command
    if command == "patterns":
        return run_pattern(args, runtime)
    if command == "demo":
        import demo
        return demo.main(args)
    if command not in ("review", "batch", "analyze"):
        import local_reports
        if command == "ui":
            import terminal_ui
        with runtime.activate():
            return terminal_ui.main(args) if command == "ui" else local_reports.main(command, args)
    outcome = run(args, runtime)
    result, code = outcome.result, outcome.exit_code
    if args.format == "text":
        from local_reports import render
        print(re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", render(result, code, args.lang == "ru")))
    elif args.format or args.dry_run or args.show_request or args.save_preview or args.explain_selection is not None or (
            command != "batch" and result):
        print(json.dumps(result, ensure_ascii=False))
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        import review_config as config
        current().ru = interface_language(sys.argv) == "ru"
        sys.exit(config.tr("Review failed. ", "Ошибка проверки. ") + config.diagnostic(str(exc)))
