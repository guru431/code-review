"""Import scripts by file name for isolated tests."""
import importlib.util
import sys
from pathlib import Path

CR_DIR = Path(__file__).resolve().parent.parent  # code-review/
sys.path.insert(0, str(CR_DIR))


def _load(mod_name: str, file_name: str):
    file_name = {"code-review-multi.py": "review_core.py", "code-review-cron.py": "review_batch.py",
                 "project-analysis.py": "project_analysis.py"}.get(file_name, file_name)
    spec = importlib.util.spec_from_file_location(mod_name, CR_DIR / file_name)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod
