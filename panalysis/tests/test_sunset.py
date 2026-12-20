from panalysis.context import load_sunset_projects


def test_reads_flag():
    registry = {"projects": {
        "a": {"path": "x", "analysis_sunset": True},
        "b": {"path": "y"},
        "c": {"path": "z", "analysis_sunset": False},
    }}
    assert load_sunset_projects(registry) == {"a"}


def test_empty():
    assert load_sunset_projects({"projects": {}}) == set()
