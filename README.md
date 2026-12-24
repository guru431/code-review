<p align="center">
  <img src="docs/icon.svg" alt="" width="72" height="72">
</p>

<h1 align="center">Code Review</h1>

<p align="center">
  <strong>AI code review from your terminal.</strong><br>
  Check Git changes before you commit, compare code with its README or review several repositories in one run.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a><br>
  <a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> ·
  <a href="#getting-started">Getting started</a> · <a href="#documentation">Documentation</a>
</p>

**Highlighted offline example** · `python review.py demo review` · exit 0, one P2.

*Why did a 5 km walk disappear when the reader chose “up to 5 km”? The filter uses `<` where it needs `<=`. The [Amber Bay gallery](docs/screenshots/README.md) shows the CLI running on a fictional walking guide with simulated model responses.*

## Features

- **Review Git changes.** Preview the files with `--dry-run`. Include local edits, staged changes and eligible untracked files, or compare a branch with its base. The reviewer asks for a source line, the impact and a specific fix for each finding.
- **Check the whole project.** Compare the implementation with the README and project instructions. The [analysis pass](docs/screenshots/analysis.png) looks at logic, performance, architecture and unmet user needs. It sends each logic finding back to the model with a second prompt to check whether the problem can actually occur.
- **Track coverage across repositories.** Split large inputs, save progress and deduplicate findings. Resume an interrupted batch or recheck files that changed or lack a complete response.
- **Reuse lessons from earlier reviews.** Build a [checklist of recurring mistakes](patterns/README.md). For example, the starter catalog asks the reviewer to check whether a failed save can erase the last good copy of a file.

Choose a local or hosted **Chat Completions API**. The CLI uses only the Python standard library and prints JSON for individual reviews and project analyses. You can read the results in a terminal or process them in a script.

## Screenshots

The [gallery](docs/screenshots/README.md) shows highlighted excerpts from simulated replies. Reproduce all six steps locally without a key or network.

**Selection** · `python review.py demo preview`

Exit 0. Three of six files selected. No requests or findings.

[![Selection](docs/screenshots/preview.png)](docs/screenshots/preview.png)

**Complete reply** · `python review.py demo review`

Exit 0, one P2, `complete: true`. Walks at the 5 km limit disappear.

[![Complete reply](docs/screenshots/review.png)](docs/screenshots/review.png)

**Cut-off reply** · `python review.py demo partial`

Exit 2, one P2 recovered, `complete: false`. Retry this part.

[![Cut-off reply](docs/screenshots/partial.png)](docs/screenshots/partial.png)

**Logic check** · `python review.py demo analysis`

Exit 0. One P2 confirmed in a second request.

[![Logic check](docs/screenshots/analysis.png)](docs/screenshots/analysis.png)

**Batch** · `python review.py demo batch`

Exit 0. Three files in one part, one P2.

[![Batch](docs/screenshots/batch.png)](docs/screenshots/batch.png)

**Checklist** · `python review.py demo patterns`

Exit 0. Two rules, one in the checklist. No review performed.

[![Checklist](docs/screenshots/patterns.png)](docs/screenshots/patterns.png)

## Getting started

You need **Python 3.11+** and **Git**. Clone the repository with `git clone https://github.com/guru431/code-review.git`. Run the next two commands from the `code-review` directory. Both work offline without an API key.

```sh
python review.py review . --dry-run
python review.py patterns build
```

The first command lists the selected files and their total character count. The second builds a local checklist from [two sample entries](patterns/seed/CATALOG.md). Only the verified entry goes into subsequent review prompts.

### Connect a model

Set the API root and a model ID your server accepts. The example uses a local server. Remote servers require HTTPS.

**Bash or Zsh**

```sh
export CODE_REVIEW_BASE_URL=http://127.0.0.1:8000/v1
export CODE_REVIEW_MODEL=local-model
```

**PowerShell**

```powershell
$env:CODE_REVIEW_BASE_URL = 'http://127.0.0.1:8000/v1'
$env:CODE_REVIEW_MODEL = 'local-model'
```

If the server needs a key, supply `CODE_REVIEW_API_KEY` through your environment or secret manager. The client appends `/chat/completions` to the API root and expects a non-streaming response with JSON in the assistant's text. Set `CODE_REVIEW_MAX_TOKENS` if the server requires an explicit output limit.

### Run a review

Replace `../amber-bay` with your project path. Start with the preview.

```sh
python review.py review ../amber-bay --dry-run
```

**Check the file list before sending code.** The model receives the full contents of selected files, even in diff mode. The scanner skips common credential locations and masks common secret formats, but it can miss sensitive data. Use a trusted endpoint. Reviews, retries and verification requests may incur charges.

```sh
python review.py review ../amber-bay
```

| Scope | Command |
| --- | --- |
| First of three file groups | `python review.py review ../amber-bay --part 1/3` |
| Project analysis | `python review.py analyze ../amber-bay` |
| Continue an interrupted analysis | `python review.py analyze ../amber-bay --resume` |

Directory reviews select tracked source and configuration files in Git repositories. Outside Git, the scanner walks the directory. It skips test directories, build output and common credential files.

For **Git changes**, run these commands from inside the target repository. They assume `code-review` is next to it. Omit `main` to review only working tree changes. With `main`, the selection also includes branch changes since the merge base. Deleted files are skipped.

```sh
python ../code-review/review.py review --diff main --dry-run
python ../code-review/review.py review --diff main
```

Run `review --staged --dry-run` inside the working tree to select only the index. In `--diff`, different staged and working versions have separate labels. Removed versions appear in `deleted`. Only eligible Git untracked files can re-enter as new. Use `--changed-lines` to include line ranges in the submitted version without deleted text. A directory walk outside Git skips nested repositories. Links and private paths stay excluded. Default formats include Python, JS/TS, PowerShell, Bash, Go, Rust, Java, C#, PHP, SQL, configuration and [other sources](review_core.py). Opt into C/C++ and headers with `--cpp`.

The scanner skips minified JS and CSS bundles, common cloud credentials, and source files above 2,000,000 bytes. Set `CODE_REVIEW_MAX_SOURCE_BYTES` to a positive byte limit to change the source cap. Other configuration files retain the 300,000-byte limit. Use `--explain-file PATH` to check one file, including in an index review.

### Preview and history

`review`, `analyze` and `batch` accept `--dry-run`, `--show-request` and `--explain-selection [FILE]`. Only the explicit message preview prints masked prompts. Character counts are measured, token estimates approximate. Verification messages depend on future responses. To identify changed inputs by name, save only fingerprints with `--save-preview`. Repeat your selection options with `--confirm ID` using the returned `preview_id`. A changed source, server, model or instruction requires a new preview.

```sh
python review.py ui
python review.py --lang en --model-lang ru review . --format text --max-requests 5
python review.py review . --passes correctness data requirements --verify-model verifier --dry-run
python review.py analyze . --document README.md#Development --test-file tests/test_example.py --dry-run
python review.py history --format text --limit 10
python review.py status
```

The interface and model languages are independent. The menu requires an interactive terminal and supports `--theme system|light|dark|mono`, `NO_COLOR` and `--ascii`. Set `--part-size N` for a source character cap. Each independent pass sees the same selection. The verifier uses the specified model at the same endpoint. Add translations, document sections and individual tests explicitly. Check the preview before sending.

Use `record_id` from JSON or `id` from history. Local commands include `status ID`, `compare OLD NEW`, `reparse ID --part 1` and `judge ID`. Use `judge ID --item 1 --decision reject --reason "…"` to save a separate human decision. Changes to the file require another look. Resume a single review by repeating the command with `--resume ID`. For CI, `--format ci` returns the schema version, status, completeness, priorities and report path. `--fail-on P2` exits 3 for P1 or P2. `--incomplete fail` exits 2 for incomplete work. Execution failures exit 1.

Use `--format text` on `status`, `history`, `compare`, `doctor` and `judge` for terminal output. Run records save the invocation options so the menu can resume the same selection. Review previews with `--resume ID` show the remaining parts. A new request limit is allowed. Checks already answered are reused. The `pending_checks` field identifies outstanding verdicts.

For CI, `--format sarif` emits SARIF 2.1.0. The priority counts, SARIF results and `--fail-on` threshold exclude suppressed, rejected and unverified findings. An empty selection stays incomplete and succeeds by default, even with `--incomplete fail`. Use `--on-empty fail` to return 2 for an empty selection. Use `--incomplete allow` to tolerate partial results. A failed operation still returns 1.

### Read the result

`review` writes JSON to standard output and diagnostics to standard error. Here is the result behind the first screenshot.

```json
{
  "complete": true,
  "parsed": {
    "summary": "The distance filter excludes the upper bound.",
    "findings": [{
      "file": "trails.py",
      "lines": "3",
      "severity": "P2",
      "category": "correctness",
      "description": "The 5 km filter hides walks of exactly 5 km.",
      "evidence": "return trail.km < limit_km",
      "suggestion": "Use <= to include walks at the limit."
    }]
  }
}
```

**`complete` tells you whether the model finished its response.** Check `parsed.findings` for reported issues and verify them against the source. In this example, try a walk of exactly 5 km with the limit set to 5.

| Result of `review` | What to do |
| --- | --- |
| Exit `0`, `complete: true` | Inspect the findings. A complete response can still report bugs. |
| Exit `0`, no JSON | No files matched. Inspect the selection with `--dry-run`. |
| Exit `2`, `complete: false` | The reply was incomplete or could not be parsed. Keep any recovered findings and retry with a smaller scope. |
| Nonzero exit without a result | Read the diagnostic on standard error. Check the arguments, Git ref and API connection. |

`analyze` returns `findings` and `complete` at the top level. Use `--no-verify` to skip the extra logic checks. Inconclusive or skipped checks can leave a finding marked `unverified`. If verdicts are pending, rerun with `--resume`.

A complete review response can contain unverified evidence. The parser accepts exact lines, consecutive lines with surrounding whitespace trimmed and literal excerpts of at least 24 characters. Check `parsed.unverified_count` and the reason on each row. A malformed response still requires a retry. Analysis checkpoints bind completed parts to their contents, stable instructions and model. Editing journals or changing the verifier keeps reusable analysis parts.

## Review multiple repositories

Save a private `projects.json` next to `review.py`. Relative paths start at the registry file. Add projects in the order you want them reviewed.

```json
{
  "projects": {
    "amber-bay": {
      "path": "../amber-bay",
      "review_exclude": ["generated/", "fixtures/*.json"],
      "review_output": "artifact"
    }
  }
}
```

```sh
python review.py --registry projects.json batch
```

- Use `batch --resume` to continue an interrupted run. Use `batch --repair` to check missing or changed content against saved responses. Keep the same registry and state directory.
- Read `coverage.complete` in the batch log under `.code-review/logs/`. A large file counts as reviewed only when all fragments of the same version have complete responses. A run capped by `CODE_REVIEW_MAX_PARTS` can exit successfully with work left.
- For scheduled runs, your scheduler can supply `CODE_REVIEW_USED_WEEKLY_PCT` and `CODE_REVIEW_USED_MONTHLY_PCT` alongside `CODE_REVIEW_MAX_WEEKLY_PCT` and `CODE_REVIEW_MAX_MONTHLY_PCT`. The tool reads these values from the environment and makes no billing API calls.

### Queue recovery

Use `batch --format json` for a per-invocation result. Its `report` names the summary. Check `not_reviewed`, `incomplete_projects` and `coverage.complete`. An empty selection may exit successfully with zero coverage. `CODE_REVIEW_MAX_PARTS` counts parts started per invocation, including incomplete replies. `--max-requests N` limits all HTTP attempts including retries and probes.

| State | Action |
| --- | --- |
| Missing or `done` | Start a new `batch` or use `batch --repair` for gaps and changes. |
| `running` | Use `batch --resume` once the local owner releases its OS lock. A busy run is skipped. Unknown or remote owners use the heartbeat timeout. |
| `paused` | Check quota and retry time. Run `batch --resume` after the pause. |
| `capped` | A new `batch` rotates to the saved cursor. Repeat `batch --repair` for cumulative coverage. |
| `abandoned` | The window expired. Run `batch --repair` for missing fragments. |

The batch window ends Sunday at 23:59:59 local time. A scheduler may supply quota readings. Manual batch runs share these limits and do not install scheduled tasks.

## Privacy and local files

Keep **`.code-review/`** private. By default it sits next to `review.py` and holds logs, model responses, checkpoints, deduplication history and the working catalog. Choose a separate location per workspace with `--home PATH` before the command or `CODE_REVIEW_HOME`. The default registry is `projects.json` inside that directory. Override it with `--registry PATH` or `CODE_REVIEW_REGISTRY`.

- **Prompt context.** Standalone reviews and analyses include past decisions only with `--archives`. They appear as untrusted text in the user message. Staged reviews ignore working-tree archives even with this option. Analysis still reads project guidance and current Markdown journals. Local delivery checks declined entries independently.
- **Redaction.** Put private rules in `redact-patterns.txt` under `--home`. Each line is a literal string, a `literal:` value or a `regex:` expression. Blank lines and lines starting with `#` are ignored. Invalid patterns stop the command. The preview reports counts per file in `redactions`. Add `--fail-on-secret` to prevent sending a selection with matches. The HTTP client rejects redirects and limits each response to 16 MiB.
- **Project writes.** Batch output defaults to `artifact` in the private directory. Setting `review_output` to `findings` also updates the project's `FINDINGS.md` and can archive entries. Use `analyze --write` to update findings, ideas, architecture notes and deduplication history. Inspect changes before committing.
- **Pattern extraction.** Each contributing project needs `"allow_patterns": true`. Projects marked `"privacy": "private"` are excluded from extraction. You can still request a review of those projects.

Choose a private `--home` outside Git or an explicitly ignored path. Run `doctor` to check the effective configuration and ignore rules for actual state files. Duplicate keys and invalid types fail validation. A registered directory and its name share the same settings. An explicit `review_output: artifact` limits analysis with `--write` to private reports and history, leaving both project journals untouched.

Use `--plan` on analysis or batch to keep a report and preview the diff without modifying the project. Batch requires `review_output: findings` for a journal plan. Apply the reviewed plan with `apply ID --select PROJECT` or keep only the report. The tool checks all selected projects, permissions and journal contents before writing. It records progress and updates deduplication history on delivery. Repeat the same apply command to finish after an interrupted write. Repeating an already applied selection is refused.

## Development

See the [local check commands](CLAUDE.md#local-checks) to install test dependencies and run the offline suites with simulated responses. The full suite includes local Git and filesystem checks.

## Documentation

| Guide | Contents |
| --- | --- |
| [Русское описание](README.ru.md) | Full overview and setup in Russian |
| [Screenshot gallery](docs/screenshots/README.md) | The Amber Bay example and PowerShell commands |
| [Recurring patterns](patterns/README.md) | Extract findings, inspect candidates and promote verified rules |
| [Contributor guide](CLAUDE.md) | Read before editing or testing the code |
| [Maintainer notes](docs/maintenance.md) | Read when changing shared modules, generated files or publication checks |

## Contributors

[Codex](https://github.com/codex) and [Claude](https://github.com/claude) assist with this project.
