"""Проверки формата GigaChat v1, диагностики и локального резерва."""

import json
import secrets
import socket

import pytest
from jsonschema import Draft202012Validator

from tools.lab_series import collection, request_object
from verdict import analysis as ai


def example():
    return {
        "description": ai.DEMO_FIELDS["description"]["enum"][1],
        "category": "Учебный образец",
        "severity": "низкий",
        "advice": "ВОССТАНОВИТЬ",
        "reason": ai.DEMO_FIELDS["reason"]["enum"][1],
        "sources": ["База"],
    }


def simulate(data, index=0):
    calls = []

    def exchange(stage, **kw):
        calls.append(stage)
        if stage == "oauth":
            return {"access_token": secrets.token_hex(18)}
        request_object(json.dumps(kw["body"]).encode())
        return {
            "choices": [
                {"finish_reason": "stop", "message": {"role": "assistant", "content": data}}
            ]
        }

    events = []
    r = ai.analyze(
        list(collection())[index],
        ai.Settings(ai.CLOUD, ai.protect(secrets.token_hex(18)), ("GigaChat-2",)),
        lambda *a: events.append(a),
        exchange,
    )
    assert calls == ["oauth", "giga"]
    return r, events


@pytest.mark.parametrize("demo", [True, False])
def test_contract(demo):
    fmt = ai.response_format(demo)
    assert fmt["type"] == "json_schema" and fmt["strict"] is True
    schema = fmt["schema"]
    Draft202012Validator.check_schema(schema)
    assert (
        set(schema["required"])
        == set(schema["properties"])
        == set(ai.SCHEMA["required"]) | (set() if demo else {"false_positive"})
    )
    assert not schema["additionalProperties"]
    validator = Draft202012Validator(schema)
    assert validator.is_valid(example()) == demo
    assert not validator.is_valid(dict(example(), advice="УДАЛИТЬ"))
    assert not validator.is_valid(dict(example(), sources="База"))
    assert not validator.is_valid(dict(example(), extra="SECRET"))


def test_response_preserved():
    r, _ = simulate(json.dumps(example(), ensure_ascii=False))
    assert (
        r["mode"] == ai.CLOUD and not r["fallback"] and all(r[k] == v for k, v in example().items())
    )
    assert r["model_version"] == "GigaChat-2"
    r, _ = simulate(json.dumps(example()), 2)
    assert r["fallback"] and r["advice"] == "КАРАНТИН"


@pytest.mark.parametrize(
    "change,hint",
    [
        ({"sources": "SECRET"}, "поле sources"),
        ({"advice": "SECRET"}, "поле advice"),
        ({"SECRET": "лишнее"}, "лишние поля"),
        ({"severity": None}, "поле severity"),
        ({"description": "SECRET Ошибка"}, "поле description"),
        ({"reason": "Текст" + "SECRET" * 80}, "поле reason"),
        ({"advice": "КАРАНТИН", "category": "SECRET Угроза"}, "поле category"),
    ],
)
def test_rejection_private(change, hint):
    r, events = simulate(json.dumps(dict(example(), **change)))
    assert r["fallback"] and hint in r["fallback_reason"]
    assert "SECRET" not in repr((r, events))


def test_missing_or_unreadable():
    obj = example()
    del obj["category"]
    r, _ = simulate(json.dumps(obj))
    assert "поле category" in r["fallback_reason"]
    r, events = simulate("SECRET не JSON")
    assert "JSON" in r["fallback_reason"] and "SECRET" not in repr((r, events))


@pytest.mark.parametrize(
    "exc,hint",
    [
        (socket.gaierror, "DNS"),
        (ConnectionRefusedError, "отклонил"),
        (ConnectionResetError, "прервано"),
    ],
)
def test_oauth_unavailable(exc, hint):
    calls = []

    def exchange(stage, **kw):
        calls.append(stage)
        raise exc("SECRET")

    r = ai.analyze(
        next(collection()),
        ai.Settings(ai.CLOUD, ai.protect(secrets.token_hex(18)), ("GigaChat-2",)),
        lambda *a: None,
        exchange,
    )
    assert r["fallback"] and hint in r["fallback_reason"] and "SECRET" not in repr(r)
    assert calls == ["oauth"]
