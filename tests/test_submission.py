"""Transport and selection regressions. All data is synthetic."""
import importlib
import json
import subprocess

import pytest

from crutils import greedy_partition, mask_secrets, mask_structure, finding_hash
import review_config as config

review = importlib.import_module("code-review-multi")


def test_mask_before_partition_and_numbering(monkeypatch):
    from panalysis.engine import _source_fragment
    key = "SYNTHETIC-MARKER-" * 12
    source = 'password =\n  "' + key + ' with spaces, and \\"quotes\\""\nrun()'
    messages = []
    def capture(req, timeout):
        messages.extend(x["content"] for x in json.loads(req.data)["messages"])
        raise OSError("offline")
    monkeypatch.setattr(review.urllib.request, "urlopen", capture)
    parts = greedy_partition([("a.py", source)], 32)
    # Keep both boundaries in the simulated request without a PEM header in the source.
    pem_label = "PRIVATE KEY"
    parts.append([("a.py", f'start="-----BEGIN {pem_label}-----"'),
                  ("b.py", "middle"), ("c.py", f'end="-----END {pem_label}-----"')])
    for part in parts:
        with pytest.raises(OSError):
            review.call_gateway(config.MODELS["default"], "", review.build_user_message(part))
    assert "middle" in messages[-1] and "c.py" in messages[-1]
    assert "SYNTHETIC" not in "".join(messages)
    excerpt = _source_fragment({"a.py": source}, "a.py", "2")
    assert "SYNTHETIC" not in excerpt and "3: run()" in excerpt
    for expr in ('monkey = run_task()', 'key = os.environ.get("TEST")'):
        assert mask_secrets(expr) == expr
    assert "words" not in mask_secrets('password = "demo value with words"')


def test_response_boundaries_and_masking():
    row = dict(file="a.py", description="issue", suggestion="fix",
               evidence='password = "private fixture"', meta={"api_key": "private fixture"})
    raw = json.dumps(row)
    for reply in ['[' + raw + ',{', '{"findings":[' + raw + '],"findings":[]}',
                  '{"findings":[' + raw + '],"score":NaN}',
                  '{"findings":[' + raw + ']} {"findings":[',
                  json.dumps({"findings": [row, dict(row, description="\ud800")]})]:
        parsed = review.parse_findings(reply, validate_review=True)
        assert parsed["_partial"] and len(parsed["findings"]) == 1
        assert "meta" not in parsed["findings"][0]
    assert "private fixture" not in json.dumps(mask_structure(
        {"raw_content": json.dumps({"findings": [row]}), "nested": [row]}))
    assert finding_hash({"description": "timeout:300"}) != finding_hash({"description": "timeout:600"})


@pytest.mark.integration
def test_git_index_isolation_and_distinct_versions(tmp_path, monkeypatch):
    def git(d, *args):
        subprocess.run(["git", "-C", str(d), *args], check=True, capture_output=True, timeout=10)
    a, b = tmp_path / "a", tmp_path / "b"
    for folder in (a, b):
        folder.mkdir()
        git(folder, "init", "-q")
        (folder / "local.json").write_text("private", encoding="utf-8")
        git(folder, "add", "local.json")
    src = a / "a.py"
    src.write_text("A", encoding="utf-8")
    git(a, "add", "a.py")
    git(a, "-c", "user.name=Demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", "A")
    git(a, "rm", "--cached", "local.json")
    (a / ".gitignore").write_text("local.json", encoding="utf-8")
    src.write_text("B", encoding="utf-8")
    git(a, "add", "a.py")
    src.write_text("C", encoding="utf-8")
    monkeypatch.chdir(a)
    monkeypatch.setenv("GIT_INDEX_FILE", str(b / ".git/index"))
    assert review.collect_files(a) == [("a.py", "C")]
    assert review.collect_diff_files(staged=True)[1] == [("a.py", "B")]
    bodies = dict(review.collect_diff_files()[1]).values()
    assert "B" in bodies and "C" in bodies and "private" not in bodies
    assert not review.collect_files(tmp_path)
