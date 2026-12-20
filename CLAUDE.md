# Contributor guide

Read [README.md](README.md) for commands and the privacy model. The original deployment
keeps its pre-extraction history in the host project's private wiki. This repository
starts with a clean history and synthetic examples.

Run from the repository root with Python 3.11+ and Git.
- Targeted tests use `python -m pytest {path} -q`.
- Fast tests use `python -m pytest -q`.
- Full tests use `python -m pytest -q -m "not manual" --timeout=300`.
- Keep tests offline. Supply fake model responses and isolated temporary directories.
- Do not publish real reviews, prompts containing source code, keys, registry files or logs.
- Keep runtime data out of the checkout's tracked files. Do not relax file selection,
  secret masking, review completeness or the opt-in rules for writing to other projects.
