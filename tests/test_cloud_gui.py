"""Сквозная проверка оконного сценария с имитацией API."""

import json
import secrets
from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QComboBox, QDialog, QLineEdit, QPushButton
from test_operator import window as window

from verdict import analysis as ai


@pytest.mark.parametrize("status", [200, 403, 404, 429])
def test_flow(window, monkeypatch, status):
    w = window
    key = secrets.token_hex(18)
    token = secrets.token_hex(18)
    calls = []

    class MockTransport:
        def __init__(self, host, timeout, context):
            self.host = host

        def request(self, verb, path, headers, body=None):
            service = next(k for k, v in ai.SITES.items() if v == (self.host, path))
            calls.append(service)
            self.status = status if service == "giga" else 200
            assert headers["User-Agent"] == "Verdict-SVM/1.0.0"
            assert headers["Authorization"] == (
                "Basic " + key if service == "oauth" else "Bearer " + token
            )
            if service == "oauth":
                self.data = {"access_token": token}
            if service == "models":
                assert verb == "GET" and not body
                self.data = {
                    "data": [{"id": "Embeddings"}, {"id": "GigaChat-2-Pro"}, {"id": "GigaChat-2"}]
                }
            if service == "giga":
                assert json.loads(body)["model"] == "GigaChat-2-Pro"
                payload = json.loads(json.loads(body)["messages"][1]["content"])
                assert set(payload["object"]) == {"signature", "type", "sha256"}
                answer = {
                    k: v["enum"][0] if "enum" in v else v["const"]
                    for k, v in ai.DEMO_FIELDS.items()
                }
                answer.update(advice="КАРАНТИН", sources=["База"])
                self.data = {
                    "choices": [
                        {
                            "message": {"content": json.dumps(answer), "role": "assistant"},
                            "finish_reason": "stop",
                        }
                    ]
                }

        def getresponse(self):
            return self

        def read(self, n):
            return json.dumps(self.data).encode()

        def close(self):
            return None

    monkeypatch.setattr(ai.http.client, "HTTPSConnection", MockTransport)

    def select(dialog):
        dialog.findChild(QComboBox).setCurrentText(ai.CLOUD)
        field = dialog.findChild(QLineEdit)
        apply = next(b for b in dialog.findChildren(QPushButton) if b.text() == "Применить")
        field.setText(key)
        assert not apply.isEnabled()
        next(
            b for b in dialog.findChildren(QPushButton) if b.text() == "Проверить подключение"
        ).click()
        model = dialog.findChild(QComboBox, "cloudModel")
        assert apply.isEnabled() and model.count() == 2 and model.currentText() == "GigaChat-2"
        model.setCurrentText("GigaChat-2-Pro")
        return 1

    monkeypatch.setattr(QDialog, "exec", select)
    w.ai_settings()
    assert w.ai.mode == ai.CLOUD and "Подключение проверено" in w.ai_status.text()
    w.demo_run()
    w.wait()
    assert calls == ["oauth", "models"]
    w.details = Mock()
    w.advice()
    w.wait()
    assert calls == ["oauth", "models", "oauth", "giga"]
    w.details.assert_called_once()
    a = w.selected()["analysis"]
    assert a["requested"] == ai.CLOUD and (a["mode"] == ai.CLOUD) == (status == 200)
    assert a["model_version"] == "GigaChat-2-Pro"
    if status == 404:
        assert "Проверить подключение" in a["fallback_reason"]
    if status != 200:
        assert str(status) in a["fallback_reason"]
    assert w.store.valid()
    assert w.store.recent()[0][3] == ("Ответ принят" if status == 200 else "Резерв")
    j = next(w.store.reports.glob("*.json")).read_text("utf-8-sig")
    h = next(w.store.reports.glob("*.html")).read_text("utf-8-sig")
    assert a in [hit["analysis"] for hit in json.loads(j)["result"]["hits"]]
    assert all(t not in j + h for t in (token, key)) and "GigaChat" in h


def test_key_changed(window, monkeypatch):
    monkeypatch.setattr(ai, "check_connection", lambda *_: (("GigaChat-2",), "OK"))

    def select(dialog):
        dialog.findChild(QComboBox).setCurrentText(ai.CLOUD)
        field = dialog.findChild(QLineEdit)
        field.setText(secrets.token_hex(16))
        buttons = {b.text(): b for b in dialog.findChildren(QPushButton)}
        buttons["Проверить подключение"].click()
        assert buttons["Применить"].isEnabled()
        field.setText(secrets.token_hex(16))
        assert not buttons["Применить"].isEnabled()
        assert not dialog.findChild(QComboBox, "cloudModel").count()
        return 0

    monkeypatch.setattr(QDialog, "exec", select)
    window.ai_settings()
    assert window.ai.mode == ai.BUILTIN
