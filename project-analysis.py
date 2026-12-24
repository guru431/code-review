"""Compatibility entry point for project analysis jobs."""
import sys
import project_analysis

if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    sys.exit(project_analysis.main())

sys.modules[__name__] = project_analysis
