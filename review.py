#!/usr/bin/env python3
"""Command-line entry point for the standalone reviewer."""
import argparse
import importlib
import json
import re
import os
from pathlib import Path
import io
from contextlib import redirect_stdout, redirect_stderr, nullcontext
import sys

ROOT = Path(__file__).resolve().parent
PATTERNS = {"build": "catalog_build", "extract": "extract", "refresh": "refresh",
            "promote": "autopromote"}


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    ru = "--lang" in sys.argv and sys.argv[sys.argv.index("--lang")+1:][:1] == ["ru"]
    def tr(en, russian):
        return russian if ru else en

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
        p.add_argument("--cpp", action="store_true", help=tr("Include C/C++ and headers", "Включить C/C++ и заголовки"))
        p.add_argument("--max-requests", type=positive, help=tr("HTTP attempts including retries", "Предел всех запросов"))
        p.add_argument("--part-size", type=positive, help=tr("Source character limit", "Предел символов кода"))
        p.add_argument("--format", choices=("text", "ci", "json"))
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
    commands.add_parser("patterns", add_help=False, help=tr("Manage the checklist", "Каталог правил"))
    for name, en, russian in [
        ("doctor", "Check local configuration", "Проверка настроек"), ("ui", "Interactive terminal", "Меню терминала"),
        ("history", "List local reports", "История"), ("status", "Inspect a run", "Состояние"),
        ("compare", "Compare two local runs", "Сравнение запусков"), ("reparse", "Parse a saved reply", "Повторный разбор"),
        ("apply", "Apply selected journal changes", "Запись по плану"), ("judge", "Record a manual decision", "Ручная оценка"),
        ("demo", "Offline Amber Bay walkthrough", "Учебный пример Amber Bay")]:
        p = commands.add_parser(name, help=tr(en, russian), add_help=False)
    args, tail = parser.parse_known_args()
    for key in ("registry", "home"):
        path = getattr(args, key)
        if path:
            os.environ["CODE_REVIEW_" + key.upper()] = str(path.resolve())
    import review_config as config
    config.language = args.model_lang or args.lang
    config.ru = ru
    command = args.command
    if command == "patterns":
        if not tail or tail[0] in ("--help", "-h"):
            print(tr("Offline: build, extract, inspect, confirm-fix, decide, revoke, evaluate. "
                     "Model and local writes: refresh, promote. --dry-run previews both.",
                     "Локально — build, extract, inspect, confirm-fix, decide, revoke, evaluate. "
                     "Модель и запись — refresh, promote. Для просмотра используйте --dry-run."))
            print("python review.py --home ../private patterns refresh --since 90 --dry-run")
            return 0
        operation = tail.pop(0)
        if operation in ("refresh", "promote") and not set(tail) & {"--help", "-h"}:
            config.read_projects()
        if operation in PATTERNS:
            return importlib.import_module("patterns." + PATTERNS[operation]).main(tail)
        from patterns.manage import main as manage
        return manage([operation, *tail])
    if command == "ui":
        return importlib.import_module("terminal_ui").main(tail)
    if command == "demo":
        return importlib.import_module("demo").main(tail)
    if command not in ("review", "batch", "analyze"):
        return importlib.import_module("local_reports").main(command, tail)
    if tail:
        parser.error(tr("Unknown arguments ", "Неизвестные параметры ") + " ".join(tail))
    if command == "review":
        if (args.staged or args.diff is not None) and (args.path or args.part):
            parser.error("--diff / --staged use the current repository, omit path and --part")
        if args.part and not re.fullmatch(r"[1-9]\d*/[1-9]\d*", args.part):
            parser.error("--part N/M")
        config.changed_lines = args.changed_lines
        args.passes = list(dict.fromkeys(args.passes))
    if command == "analyze" and args.write and args.plan:
        parser.error("Choose --plan or --write")
    config.read_projects(optional=True)
    config.cpp, config.documents, config.verify_model = args.cpp, args.document, args.verify_model
    config.test_files = args.test_file
    config.plan, config.part_size = args.plan, args.part_size
    from workflow import Session
    session = config.session = Session(args)
    config.preview = session.dry
    output = io.StringIO()
    diagnostics = io.StringIO()
    with redirect_stdout(output), (redirect_stderr(diagnostics) if ru else nullcontext()):
        if command == "review":
            code = session.review()
        elif command == "analyze":
            options = [args.target] + [opt for opt in ("--resume", "--write", "--no-verify")
                                       if getattr(args, opt[2:].replace("-", "_"))]
            code = importlib.import_module("project-analysis").main(options)
        else:
            options = [opt for opt in ("--resume", "--repair", "--wait-for-pause")
                       if getattr(args, opt[2:].replace("-", "_"))]
            code = importlib.import_module("code-review-cron").main(options)
    raw = output.getvalue().strip()
    result, code = session.finish(json.loads(raw) if raw else {}, code)
    if ru and diagnostics.getvalue():
        if code:
            print("Проверка прервана. Проверьте настройки и состояние запуска.", file=sys.stderr)
        if result.get("report"):
            print("Сводка", result["report"], file=sys.stderr)
    if args.format == "text":
        from local_reports import render
        print(re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", render(result, code, ru)))
    elif args.format or session.dry or (command != "batch" and result):
        print(json.dumps(result, ensure_ascii=False))
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        import review_config as config
        sys.exit(config.tr("Review failed. ", "Ошибка проверки. ") + config.diagnostic(str(exc)))
