#!/usr/bin/env python3
"""Command-line entry point for the standalone reviewer."""
import argparse
import importlib
import json
import os
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parent
PATTERNS = {"build": "catalog_build", "extract": "extract", "refresh": "refresh",
            "promote": "autopromote"}


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(
        description="Review code using a configured Chat Completions endpoint.",
        epilog="Start offline with: python review.py review . --dry-run")
    parser.add_argument("--registry", type=Path, help="JSON project registry")
    parser.add_argument("--home", type=Path, help="private directory for review state and logs")
    commands = parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser("review", help="review a directory or Git changes")
    review.add_argument("path", nargs="?", help="source directory (default: current directory)")
    review.add_argument("--diff", nargs="?", const="", metavar="BASE",
                        help="review changed files in the current repository, optionally against BASE")
    review.add_argument("--part", help="review one partition of a directory, e.g. 1/3")
    review.add_argument("--dry-run", action="store_true", help="list selected files without a request")
    for name, help_text in (("analyze", "project analysis and verification"),
                            ("batch", "resumable registry review"),
                            ("patterns", "build, extract, refresh or promote patterns")):
        commands.add_parser(name, add_help=False, help=help_text)
    args, tail = parser.parse_known_args()
    if args.registry:
        os.environ["CODE_REVIEW_REGISTRY"] = str(args.registry.resolve())
    if args.home:
        os.environ["CODE_REVIEW_HOME"] = str(args.home.resolve())

    if args.command == "review":
        if tail:
            parser.error("unexpected review arguments: " + " ".join(tail))
        if args.diff is not None and (args.path or args.part):
            parser.error("--diff uses the current Git repository and cannot take a path or --part")
        if args.part:
            parts = args.part.split("/")
            if (len(parts) != 2 or not all(p.isdecimal() for p in parts)
                    or not 1 <= int(parts[0]) <= int(parts[1])):
                parser.error("--part requires N/M with 1 <= N <= M")
        module = importlib.import_module("code-review-multi")
        target = Path(args.path or ".").resolve()
        if args.diff is None and not target.is_dir():
            parser.error(f"not a directory: {target}")
        if args.dry_run:
            if args.diff is not None:
                _, files = module.collect_diff_files(args.diff)
            else:
                files = module.collect_files(target)
                if args.part:
                    n, m = map(int, parts)
                    size = (len(files) + m - 1) // m
                    files = files[(n - 1) * size:n * size]
            print(json.dumps({"files": [path for path, _ in files],
                              "characters": sum(len(body) for _, body in files)}, ensure_ascii=False))
            return 0
        sys.argv = ["review", "default"]
        if args.diff is not None:
            sys.argv += ["--diff"] + ([args.diff] if args.diff else [])
        else:
            sys.argv += [str(target)] + ([args.part] if args.part else [])
        return module.main()

    if args.command == "patterns":
        if tail in (["-h"], ["--help"]):
            print("patterns {" + ",".join(PATTERNS) + "} [options]")
            return 0
        if not tail or tail[0] not in PATTERNS:
            parser.error("patterns requires one of: " + ", ".join(PATTERNS))
        script = ROOT / "patterns" / (PATTERNS[tail.pop(0)] + ".py")
    else:
        script = ROOT / {"analyze": "project-analysis.py", "batch": "code-review-cron.py"}[args.command]
    sys.argv = [str(script), *tail]
    runpy.run_path(str(script), run_name="__main__")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(f"Review failed: {exc}")
