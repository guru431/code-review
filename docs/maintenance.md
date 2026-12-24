# Maintaining Code Review

Read this guide before changing shared code, generated files, host integration or publication checks. For CLI usage and examples, see [the README](../README.md) and the [synthetic screenshot walkthrough](screenshots/README.md). For local commands and acceptance criteria, see [the contributor guide](../CLAUDE.md#local-checks).

## Module map

| Area | Where to look |
| --- | --- |
| CLI and standalone configuration | [review.py](../review.py) dispatches the public commands. [review_config.py](../review_config.py) defines the environment, registry, state paths and default host hooks. |
| File selection and single reviews | [review_core.py](../review_core.py) collects sources and archives, assembles prompts, calls the model and parses replies. |
| Batch coverage and recovery | [review_batch.py](../review_batch.py) runs the queue. [source_chunks.py](../source_chunks.py) splits large inputs, [runstate.py](../runstate.py) tracks progress, and [coverage_manifest.py](../coverage_manifest.py) records complete replies for each file version. |
| Project analysis | [project_analysis.py](../project_analysis.py) handles the analysis CLI and resumption. [panalysis/context.py](../panalysis/context.py) reads bounded context from the root instructions and journals. [panalysis/engine.py](../panalysis/engine.py) runs analysis and verification. [panalysis/routing.py](../panalysis/routing.py) routes findings and proposals. |
| Catalog and mining | [patterns/README.md](../patterns/README.md) describes extraction, candidate refresh, promotion and catalog builds. [patterns/catalog_build.py](../patterns/catalog_build.py) builds the prompt checklist. |
| Shared utilities | [crutils.py](../crutils.py) implements masking, deduplication, atomic writes and journal handling. Read its callers before changing a shared format. |

[review_runtime.py](../review_runtime.py) builds a frozen configuration for each invocation. The active context holds request counters and paths. Legacy adapters can still use the module defaults and the original scripts. The public parser supplies arguments to the runners directly. [review_transport.py](../review_transport.py) is the offline substitution point for all HTTP calls.

## Generated files

These locations are relative to the standalone state directory selected by `--home` or `CODE_REVIEW_HOME`. Its default is `.code-review/` alongside `review.py`.

| Output | Source and regeneration |
| --- | --- |
| `patterns/CATALOG.md` | The first standalone build copies [the synthetic seed](../patterns/seed/CATALOG.md). Local edits and promotion update the working copy. A later build preserves that copy. |
| `patterns/catalog.json`, `patterns/known-antipatterns.md` | `python review.py patterns build` reads the working catalog. Only verified entries can enter the prompt checklist. |
| `patterns/data/`, `patterns/CANDIDATES.md`, `patterns/CANDIDATES-archive.md` | See [the pattern workflow](../patterns/README.md#inspect-and-update-the-catalog) for the extraction, refresh and promotion commands and which ones can send model requests. |
| `logs/`, batch checkpoints and analysis `state/` | Review and analysis entry points write these files. See [batch recovery](../README.md#review-multiple-repositories) and [analysis results](../README.md#read-the-result) before retrying. Reuse the same state directory and registry for recovery. |

Change the tracked seed to update the public sample. Edit the local working catalog to update one workspace, then rebuild its derived files. Keep generated state private and out of Git. The [screenshot walkthrough](screenshots/README.md#about-the-captures--как-сделаны-снимки) records the source and capture process for the checked-in synthetic screenshots.

## Extraction history and host operations

The public checkout starts with a clean history and synthetic examples. The original deployment keeps the pre-extraction history in the calling application's private wiki. The application also owns its adapter, schedules, credentials, private state, deployment and rollback procedures. Use its operating guide when changing or recovering an integrated installation.

The standalone checkout runs directly with Python. Catalog generation is the local build command. Recovery of an interrupted review uses the saved state and `--resume` or `--repair` as described in the CLI guide.

## Local state checks

Use `python review.py --home ../private doctor` before using a custom state directory. Keep it outside Git or verify that the directory is ignored. The check never edits ignore rules. The [queue state table](../README.md#queue-recovery) distinguishes capped rotation, cumulative repair and resumed windows. Each batch attempt gets a separate report. Use the returned `report` path rather than globbing by date. A malformed checkpoint requires a backup or a fresh state directory.

`workflow.py` prepares messages and records masked responses in `runs/`. `local_reports.py` reads those records, checks write plans and records human decisions. `terminal_ui.py` uses the public entry point. The offline demo runs against temporary Git fixtures under `.tmp/`. Never stage previews, logs, local decisions or generated catalogs. Batch and analysis checkpoints use schema 1. Old batch records still pass through field validation. Analysis restarts incompatible checkpoints. A local batch lock stores the owner and is released while waiting for the retry window.

## Publication checks

Review the proposed diff and outgoing commits for private data and run the [local checks](../CLAUDE.md#local-checks) before an authorized publication. [.gitignore](../.gitignore) keeps local files out of ordinary staging. [.github-push-deny](../.github-push-deny) supplies the path denylist for the calling application's release wrapper.

- Use `git rev-parse --git-path hooks/pre-push` to locate the effective Git hook. Where installed, the GitHub `pre-push` journal guard checks the target tree and outgoing commits for findings and ideas journals and their archives. With the host helper available, `python github-journals.py --repo <checkout> check --ref HEAD` scans the checkout's committed tree and history offline.
- The host tool's `github-push.sh --check-only code-review main` checks the GitHub release, including the path denylist. It fetches GitHub refs and is intended for authorized release work.
