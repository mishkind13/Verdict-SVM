"""Разделение класса, оснований ложного срабатывания и действия оператора."""

import json
import secrets
from pathlib import PureWindowsPath
from unittest.mock import patch

import pytest
import win32api

from tools.lab_series import request_object
from verdict import analysis as ai
from verdict import publisher

LOCK = "SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1"
SIGNED = (publisher.CONFIRMED, "Microsoft Windows")


def sample():
    return {
        "name": LOCK,
        "digest": "f" * 64,
        "note": "Индикатор",
        "method": "YARA",
        "kind": "Файл",
        "path": str(PureWindowsPath(win32api.GetSystemDirectory()) / "MRT.exe"),
        "action": "Без изменений",
    }


def model():
    return {
        "description": "Обнаружены признаки вымогателя.",
        "category": "Программа-вымогатель",
        "advice": "ПРОВЕРИТЬ",
        "false_positive": "есть основания",
        "severity": "высокий",
        "reason": "Возможна реакция на встроенные сигнатуры.",
        "sources": ["База"],
    }


def run_request(recommendation):
    hit = sample()
    data = ai.cloud_object(hit, SIGNED)
    calls = []

    def exchange(service, **kwargs):
        calls.append(service)
        if service == "oauth":
            return {"access_token": secrets.token_hex(18)}
        body = json.dumps(kwargs["body"], ensure_ascii=False).encode()
        assert request_object(body) == data
        assert all(
            w.lower() not in body.decode().lower()
            for w in ["MRT.exe", "Microsoft", "System32", "C:\\"]
        )
        return {"choices": [{"message": {"content": json.dumps(recommendation)}}]}

    a = ai.analyze(
        hit,
        ai.Settings(ai.CLOUD, ai.protect(secrets.token_hex(16)), ("GigaChat-2",)),
        lambda *_: None,
        exchange,
        verification=SIGNED,
        confirmed=data,
    )
    assert calls == ["oauth", "giga"]
    ai.signature_context(hit, a, SIGNED)
    return hit, a


def test_signed_system_tool():
    hit, a = run_request(model())
    assert a["mode"] == ai.CLOUD and not a["fallback"] and a["review_first"]
    assert a["advice"] == "ПРОВЕРИТЬ" and a["category"] == "Программа-вымогатель"
    ctx = a["assessment_context"]
    assert ctx == {"signature_check": ai.SIGNATURES[0], "software_type": "системная утилита защиты"}
    preview = ai.consent_text("GigaChat-2", ai.cloud_object(hit, SIGNED))
    assert all(v in preview for v in ctx.values())
    assert not any(v in preview for v in (hit["path"], SIGNED[1], "MRT.exe"))
    assert ai.recommendation(hit, a) == "Сверить подписанный файл с оригиналом"
    assert hit["action"] == "Без изменений"
    assert ai.class_label({"category": "КАРАНТИН"}) == "Класс не установлен"


@pytest.mark.parametrize(
    "data",
    [
        {"category": "КАРАНТИН"},
        {"category": "ПРОВЕРИТЬ"},
        {"category": "Майнер"},
        {"false_positive": "99%"},
        {"advice": "УДАЛИТЬ"},
        {"advice": "ВОССТАНОВИТЬ"},
        {"reason": "Отключите защиту"},
        {"category": "Программа-вымогатель", "extra": "test"},
    ],
)
def test_unacceptable(data):
    _, a = run_request({**model(), **data})
    assert a["fallback"] and a["mode"] == ai.OFF and a["review_first"]


@pytest.mark.parametrize(
    "verified",
    [
        ("Не проверялась", "Microsoft Windows"),
        (publisher.CONFIRMED, ""),
        (publisher.CONFIRMED, "Unknown Inc"),
    ],
)
def test_not_by_name(verified):
    hit = sample()
    assert ai.cloud_object(hit, verified)["software_type"] == "исполняемый файл"
    hit["path"] = "D:/Documents/MRT.exe"
    assert ai.cloud_object(hit, SIGNED)["software_type"] == "исполняемый файл"


@pytest.mark.parametrize("status", ["Файл изменился после проверки", "Проверка подписи недоступна"])
def test_profile_change_blocks_request(status):
    hit = sample()
    with (
        patch.object(publisher, "inspect", return_value=(status, "")),
        patch.object(ai.http.client, "HTTPSConnection") as net,
    ):
        a, _, _ = ai.reassess(
            hit,
            ai.Settings(ai.CLOUD, ai.protect(secrets.token_hex(16)), ("GigaChat-2",)),
            lambda *_: None,
            catalog=None,
            demo_session=False,
            confirmed=ai.cloud_object(hit, SIGNED),
        )
    net.assert_not_called()
    assert a["context_changed"] and a["fallback"]
    assert ai.recommendation(hit, a) == "Повторно проверить файл"


def test_recommendations():
    hit = sample()
    a = model()
    a["advice"] = "КАРАНТИН"
    for reason in ai.FALSE_POSITIVE[:2]:
        a["false_positive"] = reason
        assert "проверить" in ai.recommendation(hit, a)
    a["false_positive"] = ai.FALSE_POSITIVE[2]
    assert "карантин" in ai.recommendation(hit, a)
    hit["action"] = "В карантине"
    a["advice"] = ai.REVIEW
    assert "Оставить в карантине" in ai.recommendation(hit, a)


def test_missing_fp():
    obj = model()
    del obj["false_positive"]
    _, a = run_request(obj)
    assert a["fallback"] and "false_positive" in a["fallback_reason"]
