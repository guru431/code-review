# Starter patterns

These two fictional entries demonstrate the file format and review filter. All counts and evidence labels are illustrative. The first entry appears in review prompts after the catalog is built. The second entry stays local until a reviewer verifies it.

## python

### AP-001 · Truncating the last good copy of a file [python] [P2]
**Freq:** findings=3 projects=2 models=1 fixed=yes
**Status:** verified
**Symptom:** A failed save leaves a previously valid settings file empty or incomplete.
**Detect:** A writer opens the only copy in truncate mode before serializing the replacement.
**Avoid:** Serialize to a temporary file in the same directory, close it, then atomically replace the target. Clean up if the operation fails.
**Counterexample:** An expendable cache can be rebuilt from the original data.

## js-ts

### AP-002 · Updating the UI from a stale response [js-ts] [P2]
**Freq:** findings=2 projects=2 models=2 fixed=no
**Status:** hypothesis
**Symptom:** Old search results replace the latest matches.
**Detect:** A handler updates shared state after an asynchronous request without checking which query is current.
**Avoid:** Track the current request and ignore superseded responses.
**Counterexample:** The component cancels and awaits the previous request before starting a new one.
