# Working on Code Review

Read [CLAUDE.md](CLAUDE.md) for the test contract and [README.md](README.md) for usage.
Run commands from the repository root.

- Treat the repository as public. Use synthetic examples and fixtures.
- Keep credentials in the environment and generated artifacts out of Git.
- Never commit review reports, project registries or private pattern corpora.
- Exercise the command line against a disposable repository and fake responses.
- Preserve the distinction between complete, partial and failed reviews.
- Keep the review, project analysis and pattern commands compatible with each other.
- Keep deployment-specific logic in the calling application.
- Use explicit encodings for subprocess output and files.
- Run targeted tests, the fast suite and `git diff --check` before committing.
- Verify the outbound request in tests whenever changing privacy filters.
- Avoid external calls and writes to target projects during development.
