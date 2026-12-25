"""Public CLI and transport contract using only synthetic data."""
import importlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import review_config as config

crm = importlib.import_module("code-review-multi")
CLI = Path(__file__).resolve().parents[1] / "review.py"


@pytest.mark.parametrize("filename, shared, attribute", [
    ("code-review-cron.py", "review_batch", "rotate_queue"),
    ("code-review-multi.py", "review_core", "collect_file_names"),
    ("project-analysis.py", "project_analysis", "load_run_state"),
])
def test_legacy_entry_point_exposes_members_to_file_based_loaders(filename, shared, attribute, monkeypatch):
    name = f"legacy_{shared}"
    spec = importlib.util.spec_from_file_location(name, CLI.with_name(filename))
    loaded = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, loaded)
    spec.loader.exec_module(loaded)

    implementation = importlib.import_module(shared)
    assert getattr(loaded, attribute) is getattr(implementation, attribute)
    assert sys.modules[name] is implementation


def test_no_implicit_server_or_model(monkeypatch):
    for url in ("", "http://example.invalid/v1", "https://user:key@example.invalid/v1"):
        monkeypatch.setattr(config, "GATEWAY_BASE_URL", url)
        with pytest.raises(ValueError, match="CODE_REVIEW_BASE_URL"):
            config.load_key("review")
    monkeypatch.setattr(config, "GATEWAY_BASE_URL", "http://localhost:1234/v1")
    monkeypatch.setitem(config.MODELS["default"], "role", "")
    with pytest.raises(ValueError, match="CODE_REVIEW_MODEL"):
        config.load_key("review")


def test_key_only_on_original_request_and_files_are_redacted(monkeypatch):
    example = "test-value-for-local-server"
    monkeypatch.setenv("CODE_REVIEW_API_KEY", example)
    captured = []

    def fake_api(req, timeout):
        captured.append(req)
        raise OSError("offline")

    monkeypatch.setattr(crm.transport, "urlopen", fake_api)
    with pytest.raises(OSError, match="offline"):
        crm.call_gateway(config.MODELS["default"], "system", "password = " + example)
    req, = captured
    assert req.get_header("Authorization") == "Bearer " + example
    assert "Authorization" not in req.headers
    assert example not in req.data.decode()
    assert json.loads(req.data)["model"] == "test"


def test_rate_log_does_not_store_cookies(tmp_path, monkeypatch):
    monkeypatch.setattr(crm, "LOG_DIR", tmp_path)
    crm._log_ratelimit(429, {"set-cookie": "sensitive", "retry-after": "30"})
    log, = tmp_path.iterdir()
    assert json.loads(log.read_text(encoding="utf-8"))["headers"] == {"retry-after": "30"}


@pytest.mark.integration
def test_dry_run_offline_outside_the_checkout(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    for name in ("app.py", "settings.json", "credentials.json", ".env", "secret.py"):
        (folder / name).write_text("x = 1", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=folder, check=True, timeout=10)
    subprocess.run(["git", "add", "."], cwd=folder, check=True, timeout=10)
    (folder / "untracked.py").write_text("x = 2", encoding="utf-8")
    home = tmp_path / "private"
    env = {k: v for k, v in os.environ.items() if not k.startswith("CODE_REVIEW_")}
    for target, expected in [(["."], ["app.py"]), (["--diff"], ["app.py", "untracked.py"])]:
        result = subprocess.run([sys.executable, str(CLI), "--home", str(home), "review",
                                 *target, "--dry-run"], cwd=folder, env=env, check=True,
                                capture_output=True, encoding="utf-8", timeout=15)
        assert json.loads(result.stdout)["files"] == expected
        assert not home.exists()


@pytest.mark.integration
def test_links_cannot_add_external_sources_or_archives(tmp_path):
    external = tmp_path / "outside.py"
    external.write_text("sensitive", encoding="utf-8")
    repo = tmp_path / "project"
    repo.mkdir()
    try:
        (repo / "link.py").symlink_to(external)
        (repo / "FINDINGS-archive.md").symlink_to(external)
    except OSError:
        pytest.skip("Symlinks unavailable")
    assert not crm._passes_filter(repo / "link.py", root=repo)
    assert not crm._archive_wontfix_titles(repo)
