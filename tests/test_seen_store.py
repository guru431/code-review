"""crutils.save_seen: стор с не-dict записью, которую терпит filter_seen."""
import json

import crutils


def test_save_seen_drops_non_dict_entry_instead_of_crashing(tmp_path):
    path = tmp_path / "seen.json"
    far_future = 10 ** 12  # не зависит от текущих часов: cutoff всегда меньше
    crutils.save_seen(path, {"a": {"ts": far_future}, "b": 1700000000.0, "c": "мусор"})
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": {"ts": far_future}}
