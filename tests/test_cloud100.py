"""Проверка двух этапов GigaChat на локальном имитаторе HTTPS."""

import json
import secrets
import ssl

import pytest

from tools.lab_series import collection
from verdict import analysis as ai


@pytest.mark.parametrize("stage", ["models", "giga", "oauth"])
@pytest.mark.parametrize("status", [200, 400, 401, 402, 403, 404, 408, 413, 422, 429, 500])
def test_cloud_stages(stage, status, monkeypatch):
    raw, token, hidden = (secrets.token_hex(18) for _ in range(3))
    events, calls = [], []

    class Adapter:
        def __init__(self, host, timeout, context):
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            assert 0 < timeout <= 12
            self.host = host

        def request(self, verb, path, body, headers):
            self.service = next(k for k, pair in ai.SITES.items() if pair == (self.host, path))
            calls.append(self.service)
            assert headers["User-Agent"] == "Verdict-SVM/1.0.0"
            if self.service == "oauth":
                assert headers["Authorization"] == "Basic " + raw
                assert body == b"scope=GIGACHAT_API_PERS"
            else:
                assert headers["Authorization"] == "Bearer " + token
            if self.service == "models":
                assert verb == "GET" and body is None and path == "/v1/models"
            else:
                assert verb == "POST"

        def getresponse(self):
            self.status = status if self.service == stage else 200
            return self

        def read(self, n):
            if self.status != 200:
                return hidden.encode()
            if self.service == "oauth":
                return json.dumps({"access_token": token}).encode()
            if self.service == "models":
                return json.dumps({"data": [{"id": "GigaChat"}]}).encode()
            data = {
                "category": "Класс не установлен",
                "false_positive": "недостаточно данных",
                "description": "Найден признак угрозы.",
                "severity": "средний",
                "reason": "Требуется сверка.",
                "advice": "КАРАНТИН",
                "sources": ["База"],
            }
            return json.dumps(
                {
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": json.dumps(data)},
                        }
                    ]
                }
            ).encode()

        def close(self):
            return None

    monkeypatch.setattr(ai.http.client, "HTTPSConnection", Adapter)
    key = ai.protect(raw)

    def log(*a):
        events.append(a)

    if stage == "giga":
        result = ai.analyze(
            list(collection())[2], ai.Settings(ai.CLOUD, key, models=("GigaChat",)), log
        )
        ok = result["mode"] == ai.CLOUD
    else:
        ok, result = ai.check_connection(key, log)
    assert bool(ok) == (status == 200)
    assert calls == (
        ["oauth"]
        if stage == "oauth" and not ok
        else ["oauth", "giga" if stage == "giga" else "models"]
    )
    assert all(v not in repr((events, result)) for v in [raw, token, hidden])
    if not ok:
        assert f"HTTP {status}" in str(result) and ai.STAGES[stage] in str(result)


@pytest.mark.parametrize(
    "error,expected",
    [
        (TimeoutError, "время"),
        (ssl.SSLCertVerificationError, "сертификат"),
        (OSError, "соединения"),
        (ValueError, "некорректный"),
    ],
)
def test_safe_connection_error(error, expected):
    def send(*a, **kw):
        raise error("SECRET")

    ok, note = ai.check_connection(ai.protect(secrets.token_hex(16)), lambda *_: None, send)
    assert not ok and expected in note and "SECRET" not in note


def test_missing_model():
    def send(stage, **kw):
        return (
            {"access_token": secrets.token_hex(16)}
            if stage == "oauth"
            else {"data": [{"id": "other"}]}
        )

    ok, note = ai.check_connection(ai.protect(secrets.token_hex(16)), lambda *_: None, send)
    assert not ok and "отсутствует" in note


def test_model_filter():
    ids = [
        "GigaChat-3-Ultra",
        "GigaChat-2",
        "GigaChat-2",
        "Embeddings",
        "gigaChat-2-Max",
        "GigaChat-Embedding",
        "GigaChat\n",
        None,
        "GigaChat/abc",
        "GigaChat-" + "a" * 100,
    ]
    assert ai.chat_models(
        [{"id": v} for v in ids] + [{}, None, {"id": "GigaChat-X", "type": "embedding"}]
    ) == ("GigaChat-2", "GigaChat-3-Ultra", "gigaChat-2-Max")


def test_no_model_no_request():
    result = ai.analyze(
        list(collection())[2],
        ai.Settings(ai.CLOUD, ai.protect(secrets.token_hex(16))),
        lambda *_: None,
        lambda *_a, **_k: pytest.fail("Unexpected request"),
    )
    assert result["fallback"] and "выберите модель" in result["fallback_reason"]
