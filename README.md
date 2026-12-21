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

[![PowerShell shows the distance filter in trails.py and a P2 finding that points to the strict comparison on line 3](docs/screenshots/review.png)](docs/screenshots/review.png)

*Why did a 5 km walk disappear when the reader chose “up to 5 km”? The filter uses `<` where it needs `<=`. The [Amber Bay gallery](docs/screenshots/README.md) shows the CLI running on a fictional walking guide with simulated model responses.*

## Features

- **Review Git changes.** Preview the files with `--dry-run`. Include local edits, staged changes and eligible untracked files, or compare a branch with its base. The reviewer asks for a source line, the impact and a specific fix for each finding.
- **Check the whole project.** Compare the implementation with the README and project instructions. The [analysis pass](docs/screenshots/analysis.png) looks at logic, performance, architecture and unmet user needs. It sends each logic finding back to the model with a second prompt to check whether the problem can actually occur.
- **Track coverage across repositories.** Split large inputs, save progress and deduplicate findings. Resume an interrupted batch or recheck files that changed or lack a complete response.
- **Reuse lessons from earlier reviews.** Build a [checklist of recurring mistakes](patterns/README.md). For example, the starter catalog asks the reviewer to check whether a failed save can erase the last good copy of a file.

Choose a local or hosted **Chat Completions API**. The CLI uses only the Python standard library and prints JSON for individual reviews and project analyses. You can read the results in a terminal or process them in a script.

## Screenshots

Open any image at full size. The [gallery](docs/screenshots/README.md) includes the PowerShell commands and explains how to read each result.

| **Preview the selected files** | **Recover a finding from a cut-off reply** |
| --- | --- |
| [![Git tracks six files. The dry run selects map.js, trails.py and walks.json](docs/screenshots/preview.png)](docs/screenshots/preview.png) | [![A recovered source line alongside exit code 2 and complete set to False](docs/screenshots/partial.png)](docs/screenshots/partial.png) |
| **Check batch coverage** | **Inspect the starter catalog** |
| [![One part and three files reviewed, with no incomplete projects](docs/screenshots/batch.png)](docs/screenshots/batch.png) | [![One verified check and one hypothesis in the local catalog](docs/screenshots/patterns.png)](docs/screenshots/patterns.png) |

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

## Privacy and local files

Keep **`.code-review/`** private. By default it sits next to `review.py` and holds logs, model responses, checkpoints, deduplication history and the working catalog. Choose a separate location per workspace with `--home PATH` before the command or `CODE_REVIEW_HOME`. The default registry is `projects.json` inside that directory. Override it with `--registry PATH` or `CODE_REVIEW_REGISTRY`.

- **Prompt context.** Reviews can include earlier decisions from local archives. Analysis also reads project guidance and Markdown journals. The dry run lists source files only.
- **Project writes.** Batch output defaults to `artifact` in the private directory. Setting `review_output` to `findings` also updates the project's `FINDINGS.md` and can archive entries. Use `analyze --write` to update findings, ideas, architecture notes and deduplication history. Inspect changes before committing.
- **Pattern extraction.** Each contributing project needs `"allow_patterns": true`. Projects marked `"privacy": "private"` are excluded from extraction. You can still request a review of those projects.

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
