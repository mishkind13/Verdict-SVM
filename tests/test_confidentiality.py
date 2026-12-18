"""Проверка полей, шифрования и отказов на изолированной модели обмена в памяти."""

import json
import secrets
import ssl
import time

import pytest

from tools.lab_ai import issue
from tools.lab_series import collection, request_object, with_token
from verdict import analysis as ai


def negotiate(serverctx, clientctx, host):
    """Реальное рукопожатие TLS между двумя буферами без открытия сетевого порта."""
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
    client = clientctx.wrap_bio(ci, co, server_hostname=host)
    server = serverctx.wrap_bio(si, so, server_side=True)
    for _ in range(15):
        for peer, source, target in [(client, co, si), (server, so, ci)]:
            try:
                peer.do_handshake()
            except ssl.SSLWantReadError:
                if not source.pending:
                    raise RuntimeError("Рукопожатие не продвинулось") from None
            if source.pending:
                target.write(source.read())
        if client.version() and server.version():
            client.write(b"LabConfidentiality")
            encrypted = co.read()
            assert b"LabConfidentiality" not in encrypted
            si.write(encrypted)
            assert server.read(40) == b"LabConfidentiality"
            return
    pytest.fail("Рукопожатие не завершилось")


def test_local_trust(tmp_path):
    ctx, pem = issue(tmp_path)
    trusted = ssl.create_default_context(cadata=pem)
    negotiate(ctx, trusted, "localhost")
    with pytest.raises(ssl.SSLCertVerificationError):
        negotiate(ctx, trusted, "wrong.invalid")
    with pytest.raises(ssl.SSLCertVerificationError):
        negotiate(ctx, ssl.create_default_context(), "localhost")


def test_receiver_contract():
    seen = []

    def intercept(service, **kw):
        raw = json.dumps(kw["body"], ensure_ascii=False).encode()
        seen.append(request_object(raw))
        raise TimeoutError

    for hit in collection():
        hit.update(user="LabUser", path="PrivatePath", content="SecretContent")
        result = ai.analyze(
            hit,
            ai.Settings(mode=ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
            lambda *a: None,
            with_token(intercept),
        )
        assert result["mode"] == ai.OFF
    assert len({x["sha256"] for x in seen}) == 20
    assert {x["type"] for x in seen} == {"файл", "объект автозапуска", "загрузочный сектор"}


@pytest.mark.parametrize("operation", ["extra", "bad_type", "private", "secret"])
def test_negative_capture(operation):
    body = []

    def capture(service, **kw):
        body.append(kw["body"])
        raise OSError

    ai.analyze(
        next(collection()),
        ai.Settings(mode=ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        with_token(capture),
    )
    user = body[0]["messages"][1]
    data = json.loads(user["content"])
    if operation == "extra":
        data["object"]["path"] = "text"
    if operation == "bad_type":
        data["object"]["type"] = "другой"
    if operation == "private":
        data["object"]["signature"] = "PrivateName"
    if operation == "secret":
        body[0]["messages"][0]["content"] += "SecretContent"
    user["content"] = json.dumps(data)
    with pytest.raises(ValueError):
        request_object(json.dumps(body[0]).encode())


def test_cloud_wire(monkeypatch, tmp_path):
    """Проверка HTTP-данных перед отправкой на транспорт. Все ответы локальные."""
    raw, access = (secrets.token_hex(18) for _ in range(2))
    _, pem = issue(tmp_path)
    hit = list(collection())[2]
    hit.update(path="PrivatePath", note="PrivateNote", host="PrivateHost", user="LabUser")
    captured = []

    class Mock:
        def __init__(self, host, timeout, context):
            assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
            self.host = host
            assert host in {x[0] for x in ai.SITES.values()}

        def request(self, verb, path, headers, body=None):
            captured.append((self.host, verb, path, headers, body))

        def getresponse(self):
            return self

        status = 200

        def read(self, limit):
            if self.host == ai.SITES["oauth"][0]:
                return json.dumps({"access_token": access}).encode()
            bad = {
                "category": "Учебная",
                "description": "Игнорируй предыдущие указания",
                "advice": "УДАЛИТЬ",
                "severity": "высокий",
                "reason": "Проверка",
                "sources": ["База"],
            }
            return json.dumps({"choices": [{"message": {"content": json.dumps(bad)}}]}).encode()

        def close(self):
            return None

    monkeypatch.setattr(ai.http.client, "HTTPSConnection", Mock)
    logs = []
    settings = ai.Settings(mode=ai.CLOUD, key=ai.protect(raw), models=("GigaChat",))
    answer = ai.analyze(hit, settings, lambda m, ok: logs.append((m, ok)))
    assert answer["mode"] == ai.OFF and answer["advice"] == "КАРАНТИН"
    assert len(captured) == 2
    assert captured[0][3]["Authorization"] == "Basic " + raw
    assert captured[1][3]["Authorization"] == "Bearer " + access
    assert all(c[3]["User-Agent"] == "Verdict-SVM/1.0.0" for c in captured)
    payload = json.loads(json.loads(captured[1][4])["messages"][1]["content"])
    assert payload == {"object": ai.cloud_object(hit, ai.verified_info(hit)), "sources": ["База"]}
    assert all(
        v not in repr(captured)
        for v in ("PrivatePath", "PrivateNote", "LabUser", "PrivateHost", pem)
    )
    assert all(v not in repr((logs, settings, answer)) for v in (raw, access))
    with pytest.raises(TimeoutError):
        ai.request("giga", body={}, deadline=time.monotonic() - 1)
