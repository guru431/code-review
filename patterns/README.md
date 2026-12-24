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

Extraction creates local data files under `.code-review/patterns/data/`. It normalizes review logs and looks for removed finding sections in the Git history of each eligible project. A deletion alone has no verification weight. Use `patterns inspect` to locate the commit. After checking the actual fix with Git, attest to that record with `patterns confirm-fix ID`. A declined item cannot be confirmed. Both previews run offline and leave state untouched.

Both model commands accept `--show-request`, `--confirm ID` and `--max-requests N`. The two preview modes emit JSON with a platform breakdown, the number of initial requests and a `preview_id`. Only `--show-request` includes the masked messages. Reuse the same arguments with `--confirm ID` for delivery. Promotion previews also list waiting candidates and unknown models. The default promotion ceiling is 120 calls.

The following commands can send text to the configured model and update local files.

```sh
python review.py patterns refresh --since 90
python review.py patterns promote --since 180
```

1. Refresh compares findings against saved signatures. With at least five new findings, it asks the model to group recurring issues on each platform. Groups of at least two findings go into `CANDIDATES.md`.
2. Promotion compares candidates with matching findings, earlier fixes and catalog entries. A rule needs evidence from at least two projects or three directories, plus a matching fix or two model families. A rule supported only by models remains a hypothesis.
3. Promotion rebuilds the catalog. Duplicates and rejected candidates go into `CANDIDATES-archive.md`. Candidates with insufficient evidence stay in the queue.

## Evidence and local decisions

Model aliases can be declared with `CODE_REVIEW_MODEL_FAMILIES`, a JSON object such as `{"local-model":"llama"}`. Use the same family for aliases of one model. The built-in mapping understands provider prefixes and common model names. Inspection and builds report discrepancies between rules, signatures, evidence counts and inactive IDs. Manual rules without an evidence record remain usable.

The window is measured in elapsed days from the event timestamp. Legacy logs use the date in the filename suffix at local midnight. Undated rows are omitted. Git history uses the same window. Invalid registries stop extraction. The deepest registered owner controls eligibility, and ambiguous owners are skipped.

New candidates have stable IDs derived from platform, title and detection text. Multiple models can support one occurrence, which still counts as a single instance. Promotion prioritizes examples from independent sources, records commit references and rotates the queue after its request cap. Incomplete replies leave affected candidates pending. Rebuilding validates required fields, IDs and supporting evidence before replacing the generated files. Removed IDs with signature history remain reserved.

```sh
python review.py patterns inspect
python review.py patterns decide AP-002 hypothesis --reason "Needs a verified fix"
python review.py patterns revoke demo
python review.py patterns revoke demo --apply
python review.py patterns evaluate patterns/seed/pairs.json patterns/seed/CATALOG.md
```

Inspect the proposed changes before using `--apply`. Revocation removes matching active signatures and evidence and excludes rules that lose their support. You can also supply a checkout fingerprint. Stored names can still identify moved or unregistered projects. Empty candidates leave the queue, affected confirmations are removed and revoked fingerprints in `data/revoked.json` prevent mining those checkouts again in this workspace. Review logs, original Markdown examples and the local decision trail remain private historical records. Legacy evidence without either a name or a fingerprint requires manual inspection. A duplicate with a confirmed fix marks a hypothesis for re-evaluation. Inspect its evidence before `patterns decide AP-002 verify --reason "…"`. Use `reject` with a reason to retire an entry.

Evaluation is offline. Supply two or more catalog paths to compare versions. In [the example pairs](seed/pairs.json), the keys under `ratings` are catalog filenames. Use the supplied catalog paths as keys when two versions have the same filename. A true rating means the check fired. The report separates misses, false positives and unrated examples and counts checklist characters.

**Keep the state directory private.** Requests can include excerpts of finding descriptions, past fixes, rule text and model names. Redaction can miss sensitive text. Inspect the inputs before sending them to an external endpoint. Existing candidates and catalog entries remain in the working copy after a project opts out. Use a separate `--home` for each trust boundary and keep generated data out of version control.
