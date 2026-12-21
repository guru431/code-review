# Contributor guide

[review.py](review.py) is the public entry point for reviewing Git changes or directories, analyzing projects and maintaining a catalog of recurring patterns.
Read the [CLI and privacy guide](README.md) when changing command behavior. Read the [maintainer notes](docs/maintenance.md) before changing shared modules, generators, host integration or publication checks.

## Local checks

Run development commands from the repository root with Python 3.11+ and Git. The CLI uses the standard library. There is no package build step or configured linter.

| Task | Command |
| --- | --- |
| Install test dependencies | `python -m pip install -r requirements-dev.txt` |
| Preview the source selection offline | `python review.py review . --dry-run` |
| Build a disposable starter catalog offline | `python review.py --home .tmp/<task-id>/review-home patterns build` |
| Targeted tests | `python -m pytest {path} -q` |
| Fast suite | `python -m pytest -q` |
| Full suite, including integration tests | `python -m pytest -q -m "not manual" --timeout=300` |
| Check whitespace | `git diff --check` |

Replace `{path}` with the relevant test path and `<task-id>` with a directory owned by the task.
The fast suite excludes `integration` and `manual`, has a 30-second timeout per test and a 60-second run budget. See [pytest.ini](pytest.ini) for collection and markers. Run the full suite when a change affects integration behavior.

## Privacy and approval

- This repository is public. Use synthetic fixtures and examples. Keep credentials in the environment. Never commit real reviews, prompts containing source code, keys, logs, registries, private pattern corpora or runtime artifacts.
- Keep development offline. Exercise the CLI against a disposable Git repository with simulated replies. Put test state and other temporary resources under a task-owned `.tmp/` directory. Avoid writes to target projects during development.
- Get the owner's authorization before sending project material to a model, enabling writes to another project, changing access, publishing or taking destructive actions. Use existing authorization within its original scope.
- An authorized review can send the full contents of selected files even in diff mode. Preview selection and check what source, prior decisions and catalog text the request will contain. Preserve file selection, secret masking and the opt-ins for project writes and pattern extraction.

## Compatibility and acceptance

- Preserve the public CLI and the compatibility between review, project analysis and patterns. Keep scheduling, credentials and deployment policy in the calling application. Use explicit encodings for subprocess output and files.
- `review --diff` reads Git changes from the current directory. Global options such as `--home` and `--registry` go before the subcommand. Registry paths resolve relative to the registry file.
- Preserve the distinction between complete, partial and failed reviews. Check JSON `complete` and, for batches, `coverage.complete`. A successful exit can describe an empty selection or a batch with work left.
- A privacy change needs a test that captures the actual outbound request. For changes to the analysis context, exercise [the context tests](panalysis/tests/test_context.py).
- Run the targeted tests and fast suite before committing. Check links and anchors when moving documentation and run `git diff --check`. See [publication checks](docs/maintenance.md#publication-checks) for the existing guards on authorized releases.

## Claude Code

Keep this guide self-contained. The owner's `agents-md-sync-check.py` uses it as the source when comparing project rules with [AGENTS.md](AGENTS.md). Project analysis also reads the root files as plain text. Keep the project purpose and constraints here and link to detailed guides for on-demand reading.

A local `.claude/claude-switch.ps1`, when present, is a managed copy of `scripts/claude-switch.ps1` in `claude-bundle`. Update the master through the bundle and let `ClaudeGitPushAll` refresh the copy.
