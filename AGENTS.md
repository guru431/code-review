# Working on Code Review

Code Review is a Python CLI for Git and directory reviews, project analysis and recurring patterns.
Run development commands from the repository root with Python 3.11+ and Git.

## Where to look

- Read the [contributor guide](CLAUDE.md) before editing for the local commands, test contract, approval boundaries and completion criteria.
- Read [CLI usage](README.md) when changing arguments, output or user-facing privacy behavior.
- Read the [maintainer notes](docs/maintenance.md) when changing shared modules, generated files or publication checks.
- Read the [pattern workflow](patterns/README.md) before changing the catalog or its inputs.

## Rules for changes

- Keep the public entry point [review.py](review.py) and the review, analysis and pattern commands compatible. Keep deployment-specific logic in the calling application.
- Treat the repository as public. Keep credentials in the environment and real prompts, reviews, logs, registries, private corpora and generated runtime artifacts out of Git.
- Exercise the CLI in a disposable Git repository using synthetic fixtures and simulated model replies. Keep development offline and avoid writes to target projects.
- Preserve file selection, masking and write opt-ins. Test the outbound request itself when changing privacy filters.
- Keep complete, partial and failed results distinguishable. Use explicit encodings for files and subprocess output.
- Before committing, run the [targeted and fast checks](CLAUDE.md#local-checks) and verify any changed links and anchors.
