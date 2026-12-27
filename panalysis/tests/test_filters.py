import pytest

from panalysis.filters import apply_antinoise_filter


def _feat(desc, pain=""):
    return {"dimension": "feature", "severity": "P3", "description": desc, "suggestion": "s", "pain": pain}


def test_drops_feature_without_pain():
    out = apply_antinoise_filter([_feat("добавить кэш", pain="")], sunset=False)
    assert out == []


@pytest.mark.parametrize("pain", [1, ["manual work"], {"detail": "manual work"}])
def test_drops_feature_with_non_text_pain(pain):
    valid = _feat("Export CSV", pain="Users copy rows one by one")
    assert apply_antinoise_filter([_feat("Add import", pain=pain), valid], sunset=False) == [valid]


def test_keeps_feature_with_pain():
    out = apply_antinoise_filter([_feat("экспорт в CSV", pain="пользователи копируют вручную")], sunset=False)
    assert len(out) == 1


def test_drops_starter_pack_blacklist():
    f = _feat("добавить unit-тесты для покрытия", pain="нет тестов")
    assert apply_antinoise_filter([f], sunset=False) == []


def test_caps_features_at_three():
    feats = [_feat(f"фича {i}", pain=f"боль {i}") for i in range(6)]
    out = apply_antinoise_filter(feats, sunset=False)
    assert sum(1 for x in out if x["dimension"] == "feature") == 3


def test_sunset_suppresses_all_features():
    feats = [_feat("реальная фича", pain="реальная боль")]
    logic = [{"dimension": "logic", "severity": "P1", "description": "баг", "suggestion": "fix"}]
    out = apply_antinoise_filter(feats + logic, sunset=True)
    assert all(x["dimension"] != "feature" for x in out)
    assert len(out) == 1


def test_passes_logic_untouched():
    logic = [{"dimension": "logic", "severity": "P2", "description": "x", "suggestion": "y"}]
    assert apply_antinoise_filter(logic, sunset=False) == logic



def test_suppresses_english_boilerplate():
    feature = _feat("Add unit tests", pain="No tests")
    assert apply_antinoise_filter([feature], sunset=False) == []
