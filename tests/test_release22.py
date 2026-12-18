"""Регрессии по контрольной коллекции, ответам модели и отчётности 0.22."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from tools.lab_series import collection, with_token
from verdict import analysis as ai
from verdict import scan
from verdict.catalog import Catalog
from verdict.storage import Storage, as_html, stamp


def response(**overrides):
    """Корректный ответ для искусственного индикатора."""
    value = {
        "description": "Есть совпадение с индикатором.",
        "category": "Класс не установлен",
        "false_positive": "недостаточно данных",
        "severity": "средний",
        "advice": "КАРАНТИН",
        "reason": "Требуется проверка.",
        "sources": ["База"],
    }
    value.update(overrides)
    return {"message": {"role": "assistant", "content": json.dumps(value)}, "finish_reason": "stop"}


def test_hash_index():
    """Проверить индекс по уже известным хешам без сборки файлов и пересчёта их содержимого."""
    db = Catalog(Path("assets"))
    scanner = scan.Scanner(db)
    for index, digest in enumerate(db.hashes):
        scanner.check(str(index), None, digest, 0)
    assert len(scanner.result.hits) == len(db.hashes) == 134597
    assert {h.digest: h.name for h in scanner.result.hits} == db.hashes
    assert all(h.method == "SHA-256" for h in scanner.result.hits)
    assert (
        db.hashes["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]
        == "Test.EICAR"
    )


@pytest.mark.parametrize("index", range(20))
def test_series_offline(index):
    hit = list(collection())[index]
    blocked = Mock(side_effect=OSError("Тестовая недоступность"))
    result = ai.analyze(
        hit,
        ai.Settings(ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        blocked,
    )
    assert blocked.call_count == 1
    assert result["requested"] == ai.CLOUD and result["mode"] == ai.OFF
    assert result["fallback"] and result["elapsed_ms"] >= 0
    assert "резерв" in ai.summary(result) and result["description"] == hit["note"]
    assert result["advice"] == ("ВОССТАНОВИТЬ" if index == 0 else "КАРАНТИН")
    if ai.boot_hit(hit):
        assert "ручная сверка" in result["reason"]
    blocked.reset_mock()
    neutral = ai.analyze(hit, ai.Settings(ai.OFF), lambda *a: None, blocked)
    assert not blocked.called and not neutral["fallback"]
    assert "резерв" not in ai.summary(neutral)


@pytest.mark.parametrize(
    "kind",
    [
        "extra",
        "role",
        "truncated",
        "tool",
        "function",
        "control",
        "width",
        "line",
        "hidden",
        "surrogate",
    ],
)
def test_invalid_response(kind):
    sample = list(collection())[2]
    choices = [response()]
    if kind == "extra":
        choices.append(response())
    elif kind == "role":
        choices[0]["message"]["role"] = "user"
    elif kind == "truncated":
        choices[0]["finish_reason"] = "length"
    elif kind in {"tool", "function"}:
        choices[0]["message"]["tool_calls" if kind == "tool" else "function_call"] = [
            {"name": "sample"}
        ]
    else:
        text = {
            "control": "Текст\u0007",
            "line": "Текст\u2028",
            "hidden": "Текст\u200b",
            "width": "Текст ＜пример＞",
            "surrogate": "Текст\ud800",
        }[kind]
        choices = [response(reason=text)]
    out = ai.analyze(
        sample,
        ai.Settings(ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        with_token(Mock(return_value={"choices": choices})),
    )
    assert out["fallback"] and out["mode"] == ai.OFF and "отклонён" in out["reason"]


def test_repeated_key():
    with pytest.raises(ValueError, match="Повтор"):
        json.loads('{"choices":[{"message":{},"message":{}}]}', object_pairs_hook=ai.unique)


def test_late_answer(monkeypatch):
    clock = [1.0]
    monkeypatch.setattr(ai.time, "monotonic", lambda: clock[0])

    def late(*args, **kwargs):
        clock[0] += 28.1
        return {"choices": [response()]}

    out = ai.analyze(
        list(collection())[2],
        ai.Settings(ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        with_token(late),
    )
    assert out["fallback"] and out["elapsed_ms"] == 28100


@pytest.mark.parametrize("reject", [False, True])
def test_report_roundtrip(tmp_path, reject):
    hit = list(collection())[2]
    reply = (
        Mock(side_effect=TimeoutError()) if reject else Mock(return_value={"choices": [response()]})
    )
    analysis = ai.analyze(
        hit,
        ai.Settings(ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        with_token(reply),
    )
    assert analysis["fallback"] == reject
    hit["note"] = analysis["description"]
    result = scan.Result(
        checked=1, hits=[scan.Finding(**hit, path="text.txt", method="YARA", analysis=analysis)]
    )
    store = Storage(tmp_path / "store")
    try:
        report = store.finish(Catalog(Path("assets")), "Выборочная", ["text.txt"], stamp(), result)
        record = store.read(report["id"])
        assert record["result"]["hits"][0]["analysis"] == analysis
        assert ai.summary(analysis) in as_html(record) and store.valid()
        assert ai.summary({"mode": ai.OFF}) == ai.OFF
    finally:
        store.close()
