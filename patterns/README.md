# Recurring patterns

The pattern commands turn findings from multiple reviews into a local checklist. Run all commands from the repository root. Keep the same `--home` directory when recording reviews and building the checklist.

## Try the starter catalog offline

```sh
python review.py patterns build
```

The first build copies [two synthetic entries](seed/CATALOG.md) to `.code-review/patterns/CATALOG.md`. Each build reads that working copy and writes two files.

- `catalog.json` includes every entry and its evidence counts.
- `known-antipatterns.md` contains only verified checks that fit the prompt budget. Subsequent reviews include this file in the system prompt.

Review the local Markdown file, edit any rules you want to change, then rebuild. Later builds preserve your edits. In the seed, AP-001 is included in the checklist and AP-002 demonstrates a hypothesis.

## Choose which projects can contribute

Use `--registry` before the command or create `.code-review/projects.json`. Paths inside the registry resolve relative to that file. The following example assumes a checkout named `demo` alongside `code-review`.

```json
{
  "projects": {
    "demo": {
      "path": "../../demo",
      "allow_patterns": true
    }
  }
}
```

Each contributing project needs explicit opt-in. A project marked `"privacy": "private"` is excluded. Review logs carry a fingerprint of the resolved project directory. Logs with no fingerprint, ambiguous matches or another checkout of the same name are skipped. Run a new review after moving the checkout.

## Inspect and update the catalog

```sh
python review.py patterns extract --since 60
python review.py patterns refresh --dry-run
python review.py patterns promote --dry-run
```

Extraction creates local data files under `.code-review/patterns/data/`. It normalizes review logs and looks for removed finding sections in the Git history of each eligible project. A removed section can be evidence of a fix. Verify the change before relying on it. Both previews run offline and leave state untouched.

The following commands can send text to the configured model and update local files.

```sh
python review.py patterns refresh --since 90
python review.py patterns promote --since 180
```

1. Refresh compares findings against saved signatures. With at least five new findings, it asks the model to group recurring issues on each platform. Groups of at least two findings go into `CANDIDATES.md`.
2. Promotion compares candidates with matching findings, earlier fixes and catalog entries. A rule needs evidence from at least two projects or three directories, plus a matching fix or two model families. A rule supported only by models remains a hypothesis.
3. Promotion rebuilds the catalog. Duplicates and rejected candidates go into `CANDIDATES-archive.md`. Candidates with insufficient evidence stay in the queue.

**Keep the state directory private.** Requests can include excerpts of finding descriptions, past fixes, rule text and model names. Redaction can miss sensitive text. Inspect the inputs before sending them to an external endpoint. Existing candidates and catalog entries remain in the working copy after a project opts out. Use a separate `--home` for each trust boundary and keep generated data out of version control.
