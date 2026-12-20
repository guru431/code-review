"""Keep tests offline and isolate state before any review modules are imported."""
import os
from pathlib import Path
import tempfile

import pytest


def pytest_configure(config):
    base = Path(__file__).resolve().parent / ".tmp" / "pytest"
    base.mkdir(parents=True, exist_ok=True)
    state = tempfile.TemporaryDirectory(dir=base)
    config.add_cleanup(state.cleanup)
    env = pytest.MonkeyPatch()
    config.add_cleanup(env.undo)
    for key in tuple(os.environ):
        if key.startswith("CODE_REVIEW_"):
            env.delenv(key)
    env.setenv("CODE_REVIEW_HOME", state.name)
    env.setenv("CODE_REVIEW_FINDINGS_LOCK", str(Path(state.name) / "test.lock"))
    env.setenv("CODE_REVIEW_BASE_URL", "http://127.0.0.1:1/v1")
    env.setenv("CODE_REVIEW_MODEL", "test")
