# Code Review

Review a Git working tree, check a directory for design issues, or run a queue of projects against a Chat Completions API. The reviewer asks for evidence from the source and records whether the model finished each part. It can turn recurring findings into a checklist for later reviews.

## Preview a review offline

Use Python 3.11 or newer and Git. The CLI uses the Python standard library. Clone this repository, then run the commands from its root. You can also pass the full path to `review.py`.

```sh
python review.py review . --dry-run
python review.py patterns build
```

The first command lists selected files and the character count. The second builds a checklist from two synthetic examples. Both work without a key or a network connection.

## Connect a model

Set the API root and the model ID in your shell. Set `CODE_REVIEW_API_KEY` through your environment or secret manager if the server requires authentication. For a local server, replace the sample model ID with one it serves.

```sh
export CODE_REVIEW_BASE_URL=http://127.0.0.1:8000/v1
export CODE_REVIEW_MODEL=local-model
python review.py review ../demo --dry-run
python review.py review ../demo
```

In PowerShell use `$env:CODE_REVIEW_MODEL = 'local-model'` and the same syntax for the API root. Remote endpoints require HTTPS. The client appends `/chat/completions`, sends non-streaming messages and expects JSON in the assistant's text response. Set `CODE_REVIEW_MAX_TOKENS` if the server needs an explicit output limit.

**Review the file list before sending code.** A review transmits full selected files to the configured server. The client filters sensitive paths and masks common credential formats, but it cannot recognize every secret. Use a trusted endpoint and check your repository's disclosure rules. A configured endpoint can charge for every request, including retries and verification.

## Commands

| Command | Scope and output |
| --- | --- |
| `python review.py review PATH` | One review. Prints JSON and saves a local diagnostic log. Use `--part 1/3` for one of three file groups. |
| `python /path/to/review.py review --diff` | Run inside the target repository. Includes staged, unstaged and eligible untracked files. Add a base ref after `--diff` to include branch changes. |
| `python review.py analyze PATH` | Checks logic, performance, architecture and features. Verifies logic findings in a second request. Prints JSON. |
| `python review.py --registry projects.json batch` | Reviews projects in registry order. Splits large inputs, records coverage and deduplicates findings. |
| `python review.py patterns build` | Generates a local checklist from verified catalog entries. See [Recurring patterns](patterns/README.md) for extraction, refresh and promotion. |

Directory reviews select tracked source and configuration files in Git repositories. Outside Git the scanner walks the directory. Diff mode reviews current contents of changed files, including local edits. Deleted files have no contents to review. The scanner omits tests, build output and common credential locations. Inspect the selection with `--dry-run`, including in diff mode.

A successful review might return the following JSON.

```json
{
  "complete": true,
  "parsed": {
    "summary": "One boundary condition needs attention.",
    "findings": [{
      "file": "stats.py",
      "lines": "12",
      "severity": "P2",
      "category": "correctness",
      "description": "An empty input causes division by zero.",
      "evidence": "return total / len(values)",
      "suggestion": "Handle an empty sequence before dividing."
    }]
  }
}
```

Verify findings against the cited file. For a manual review, exit code 0 means the response was complete or no files matched. Exit code 2 after a model response means coverage was incomplete, even if some findings were recovered. A nonzero exit also signals command or transport errors. A complete review can still contain findings.

## Project analysis and batch runs

Analysis also reads project guidance and local Markdown journals when present. `analyze --resume` reuses completed parts after interruption. `--no-verify` omits the additional verification pass. Use `--write` only when you want to update project findings and ideas, record deduplication history and save architecture notes.

Keep the registry private. Paths are relative to the registry file unless absolute. This example assumes `projects.json` is in the tool checkout and `demo` is next to it.

```json
{
  "projects": {
    "demo": {
      "path": "../demo",
      "review_exclude": ["generated/", "fixtures/*.json"],
      "review_output": "artifact"
    }
  }
}
```

```sh
python review.py --registry projects.json batch
python review.py --registry projects.json batch --resume
python review.py --registry projects.json batch --repair
```

Use `--resume` for interrupted work and `--repair` to recheck missing or changed content. The batch manifest counts a version of a large file only after all its slices have complete responses. The default `artifact` output keeps results in the state directory. Setting `review_output` to `findings` also updates and archives entries in the target's `FINDINGS.md`. Inspect changes before committing.

Use an OS scheduler to run the batch command periodically. Set `CODE_REVIEW_MAX_PARTS` to cap work per run. A scheduler can pass `CODE_REVIEW_USED_WEEKLY_PCT` and `CODE_REVIEW_USED_MONTHLY_PCT` alongside `CODE_REVIEW_MAX_WEEKLY_PCT` and `CODE_REVIEW_MAX_MONTHLY_PCT`. These readings are optional. The tool does not query your provider's billing API.

## Private state

By default the tool keeps logs, model responses, checkpoints, deduplication data and the working catalog under `.code-review/` alongside `review.py`. Treat them as confidential. For an explicit private location use `--home PATH` before the command or set `CODE_REVIEW_HOME`. Use the same location when resuming. For a registry use `--registry PATH` or `CODE_REVIEW_REGISTRY`. The default is `projects.json` under the state directory.

Use separate state directories for unrelated workspaces. The reviewer can include relevant decisions from local findings and ideas archives in prompts. Pattern mining in standalone mode requires an explicit per-project opt-in. Excluding a project from mining does not disable an explicitly requested review of it.

## Development

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m pytest -q -m "not manual" --timeout=300
```

Tests use synthetic source files and simulated responses. The full suite includes local Git and filesystem checks. No paid API access is required.
