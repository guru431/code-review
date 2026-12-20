"""mask_structure: маскировка значений ДО сериализации — результат остаётся валидным JSON."""
import json

from conftest import _load

cru = _load("crutils_mod", "crutils.py")


def test_masks_string_leaves():
    out = cru.mask_structure({"raw": 'api_key="sk-abcdefghijklmnop"'})
    assert "sk-abcdefghijklmnop" not in out["raw"]
    assert "REDACTED" in out["raw"]


def test_walks_nested_dicts_and_lists():
    src = {"parts": [{"body": "token=0123456789abcdef"}, {"body": "чисто"}]}
    out = cru.mask_structure(src)
    assert "0123456789abcdef" not in out["parts"][0]["body"]
    assert out["parts"][1]["body"] == "чисто"


def test_masks_value_in_a_python_repr():
    # Регрессия 19.08.2026: разделитель искался сразу после имени, поэтому в
    # питоновском репре (`{'API_TOKEN': 'value'}`) закрывающая кавычка рвала
    # совпадение. Такой репр печатает любой упавший assert, а test-sweep гонит
    # через mask_secrets хвосты всех красных наборов — значение уезжало живым.
    out = cru.mask_secrets("assert cfg == {'API_TOKEN': 'EXAMPLEVALUE1234567'}")
    assert "EXAMPLEVALUE1234567" not in out
    assert "API_TOKEN" in out, "имя ключа сохраняется — иначе непонятно, что утекло"


def test_masks_value_in_a_json_field():
    """Та же форма в JSON: значение уходит, структура остаётся разбираемой."""
    out = cru.mask_secrets('{"api_key": "EXAMPLEVALUE1234567", "n": 1}')
    assert "EXAMPLEVALUE1234567" not in out
    assert json.loads(out)["n"] == 1


def test_leaves_non_strings_intact():
    src = {"n": 42, "f": 1.5, "b": True, "none": None}
    assert cru.mask_structure(src) == src


def test_does_not_mutate_source():
    src = {"raw": 'password="hunter2hunter2"'}
    cru.mask_structure(src)
    assert src["raw"] == 'password="hunter2hunter2"'


def test_result_survives_json_roundtrip():
    # Регрессия: mask_secrets() по готовому JSON резал значения вместе с кавычками,
    # и файл переставал парситься (cron/logs/code-review-cron_raw/demo_2026-08-08.json).
    # Значение намеренно не в форме реального облачного ключа: secret-guard
    # в pre-commit ловит такие литералы даже внутри тестов.
    secret = "EXAMPLESECRET1234567"
    payload = {"project": "demo",
               "raw_content": f'нашли утечку: aws_secret_key = "{secret}" в конфиге',
               "usage": {"total_tokens": 123}}
    text = json.dumps(cru.mask_structure(payload), ensure_ascii=False, indent=2)
    back = json.loads(text)                       # не должно бросить
    assert back["usage"]["total_tokens"] == 123
    assert secret not in text


# Реальная форма из cron/logs/code-review-cron_raw/widget_2026-08-08.json:
# внутри JSON-строки код процитирован с экранированными кавычками, и generic-паттерн
# `(...token)(\s*[:=]\s*['"]?)([^\s'",]{8,})` съедает `os.environ.get(\` ВМЕСТЕ с
# обратным слэшем. Уцелевшая `"` закрывает JSON-строку раньше времени.
_ESCAPED_QUOTE_PAYLOAD = {
    "raw_content": 'JUDGE_TOKEN = os.environ.get("CLAUDE_AGENT_TOKEN") or fallback'
}


def test_old_approach_corrupts_escaped_quotes():
    # Фиксируем ПРИЧИНУ. Если паттерны когда-нибудь станут безопасными, тест
    # упадёт и напомнит пересмотреть необходимость mask_structure.
    broken = cru.mask_secrets(json.dumps(_ESCAPED_QUOTE_PAYLOAD, ensure_ascii=False, indent=2))
    try:
        json.loads(broken)
        assert False, "ожидалось повреждение JSON старым подходом"
    except json.JSONDecodeError:
        pass


def test_new_approach_survives_escaped_quotes():
    text = json.dumps(cru.mask_structure(_ESCAPED_QUOTE_PAYLOAD), ensure_ascii=False, indent=2)
    back = json.loads(text)                       # не должно бросить
    assert "REDACTED" in back["raw_content"]      # маскировка всё ещё работает
    assert "CLAUDE_AGENT_TOKEN" in back["raw_content"]  # имя ключа сохраняется
