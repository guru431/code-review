"""Run the public CLI on a temporary six-file fixture with an in-process fake transport."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
STEPS = ("preview", "review", "partial", "analysis", "batch", "patterns")


def fixture(root):
    root.mkdir()
    files = {"README.md": "# Amber Bay\nInclude walks up to and including the distance limit.",
             "map.js": "export const center = [1, 2];",
             "walks.json": '[{"km": 5}]',
             "settings.json": '{"theme": "light"}',
             "tests/test_trails.py": "def test_map(): pass",
             "trails.py": 'def within_limit(trail, limit_km):\n    """Include walks up to and including the distance limit."""\n    return trail.km < limit_km\n'}
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(exist_ok=True)
        p.write_text(body, encoding="utf-8")
    import review_config as config
    for args in (["init", "-q"], ["add", "."]):
        subprocess.run(["git", "-C", str(root), *args], env=config.git_env(), timeout=10,
                       check=True, capture_output=True)


def answer(request, timeout):
    message = json.loads(request.data)["messages"][0]["content"]
    row = {"file": "trails.py", "lines": "3", "severity": "P2",
           "description": "A 5 km walk fails a 5 km limit.", "suggestion": "Use <=."}
    if "boolean" in message:
        result = {"real": True, "reason": "The strict comparison excludes equality."}
    else:
        if "implementation against" in message:
            row["dimension"] = "logic"
        else:
            row.update(category="correctness", evidence="return trail.km < limit_km")
        result = {"findings": [row], "summary": "The upper bound is excluded."}
    partial = step == "partial"
    raw = json.dumps(result)
    if partial:
        raw = raw.split("],")[0] + ',{"file":'
    return BytesIO(json.dumps({"choices": [{"finish_reason": "length" if partial else "stop",
                                             "message": {"content": raw}}]}).encode())


def main(argv):
    parser = argparse.ArgumentParser(prog="review.py demo", description=__doc__)
    parser.add_argument("step", choices=STEPS)
    args = parser.parse_args(argv)
    parent = ROOT / ".tmp"
    parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        target = Path(tmp) / "amber-bay"
        fixture(target)
        reg = Path(tmp) / "projects.json"
        reg.write_text(json.dumps({"projects": {"amber-bay": {"path": "amber-bay"}}}), encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if not k.startswith("CODE_REVIEW_")}
        env.update(CODE_REVIEW_HOME=str(Path(tmp) / "private"), CODE_REVIEW_REGISTRY=str(reg),
                   CODE_REVIEW_MODEL="demo", CODE_REVIEW_BASE_URL="http://127.0.0.1:1/v1")
        return subprocess.run([sys.executable, str(Path(__file__)), args.step], cwd=target,
                              timeout=30, env=env).returncode


if __name__ == "__main__":
    import review
    step = sys.argv[1]
    cli = {"preview": ["review", ".", "--dry-run"], "review": ["review", "."],
           "partial": ["review", "."], "analysis": ["analyze", "."],
           "batch": ["batch", "--format", "json"], "patterns": ["patterns", "build"]}
    with patch("urllib.request.urlopen", answer):
        sys.argv = ["review.py", *cli[step]]
        rc = review.main()
        if step == "patterns":
            print((Path(os.environ["CODE_REVIEW_HOME"]) / "patterns/catalog.json").read_text(encoding="utf-8"))
        sys.exit(rc)
