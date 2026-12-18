"""Критические операции тестируются на временных файлах и имитациях API."""

import json
import secrets
import time
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace as Obj

import pytest
from cryptography.exceptions import InvalidSignature

from tools.lab_series import with_token
from verdict import analysis as ai
from verdict import system as win
from verdict import vault
from verdict.catalog import Catalog
from verdict.samples import demo_catalog, examples
from verdict.scan import Scanner
from verdict.storage import Storage, stamp


def finding():
    return {
        "name": "Lab_Ransomware",
        "kind": "Файл",
        "digest": secrets.token_hex(32),
        "path": r"C:\PrivateFolder\personal.docx",
        "note": "Локальный вывод",
        "origin": "Служба",
    }


def answer(**updates):
    return json.dumps(
        dict(
            {
                "description": "Совпадение с индикатором",
                "category": "Программа-вымогатель",
                "false_positive": "недостаточно данных",
                "reason": "Требуется проверка",
                "severity": "высокий",
                "advice": "КАРАНТИН",
                "sources": ["База"],
            },
            **updates,
        ),
        ensure_ascii=False,
    )


def test_off_and_failed():
    calls = []

    def reject(*args, **kw):
        calls.append(args)
        raise TimeoutError

    log = []
    for mode in [ai.OFF, ai.CLOUD]:
        out = ai.analyze(
            finding(),
            ai.Settings(mode, key=ai.protect("lab-test-only"), models=("GigaChat",)),
            lambda *a: log.append(a),
            reject,
        )
        assert out["mode"] == ai.OFF and out["advice"] == "КАРАНТИН"
    assert calls == [("oauth",)] and not log[-1][1]
    with pytest.raises(ValueError):
        ai.analyze(dict(finding(), name="bad\npath"), ai.Settings(), print, reject)
    with pytest.raises(ValueError):
        ai.protect("short")


@pytest.mark.parametrize("i", range(20))
def test_model_contract(i):
    payload = finding()
    calls = []

    def send(service, **kw):
        calls.append(service)
        user = json.loads(kw["body"]["messages"][1]["content"])
        assert user["object"] == {
            "signature": payload["name"],
            "sha256": payload["digest"],
            "type": "объект автозапуска",
            "signature_check": "не проверена",
            "software_type": "тип не установлен",
        }
        assert "PrivateFolder" not in str(kw) and payload["note"] not in str(kw)
        return {"choices": [{"message": {"content": answer(description=f"Образец {i}")}}]}

    result = ai.analyze(
        payload,
        ai.Settings(ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *args: None,
        with_token(send),
    )
    assert (
        calls == ["giga"] and result["mode"] == ai.CLOUD and result["description"] == f"Образец {i}"
    )


@pytest.mark.parametrize(
    "raw",
    [
        "{}",
        "invalid",
        "x" * 6000,
        '{"a":1,"a":2}',
        answer(extra=True),
        answer(reason="Запустите приложение"),
        answer(reason="Сайт https://example.org"),
        answer(sources=["Другое"]),
        answer(advice="УДАЛИТЬ"),
        answer(advice="ВОССТАНОВИТЬ"),
    ],
)
def test_bad_answer(raw):
    result = ai.analyze(
        finding(),
        ai.Settings(ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        with_token(lambda *a, **kw: {"choices": [{"message": {"content": raw}}]}),
    )
    assert result["mode"] == ai.OFF and "отклонён" in result["reason"]


def test_unconfirmed_deletion():
    secret = secrets.token_hex(16)
    opts = ai.Settings(ai.CLOUD, key=ai.protect(secret), models=("GigaChat",))
    calls = []

    def send(service, **kw):
        calls.append(service)
        if service == "oauth":
            assert kw["secret"] == secret
            return {"access_token": secrets.token_hex(16)}
        assert secret not in str(kw)
        return {"choices": [{"message": {"content": answer(advice="УДАЛИТЬ", sources=["База"])}}]}

    result = ai.analyze(finding(), opts, lambda *a: None, send)
    assert calls == ["oauth", "giga"] and result["advice"] == "КАРАНТИН"
    assert result["fallback"] and not result["context"] and secret not in repr(opts)


def test_https_fake(monkeypatch):
    calls = []

    class Adapter:
        def __init__(self, host, timeout, context):
            assert host in [s[0] for s in ai.SITES.values()] and 0 < timeout <= 12

        def request(self, verb, path, body, headers):
            calls.append((verb, path))

        def getresponse(self):
            return Obj(status=200, read=lambda n: b'{"ok":1}')

        def close(self):
            calls.append(None)

    monkeypatch.setattr(ai.http.client, "HTTPSConnection", Adapter)
    for service in ai.SITES:
        assert ai.request(service, secret=secrets.token_hex(8), deadline=time.monotonic() + 10) == {
            "ok": 1
        }
    assert len(calls) == 6
    with pytest.raises(TimeoutError):
        ai.request("giga", deadline=0)


def test_catalog_update(tmp_path):
    db = Catalog(Path("assets"))
    assert len(db.hashes) >= 4167 and db.count >= 287
    source = Path("assets/Update.vdb")
    dest = tmp_path / "active.vdb"
    db = db.update(source, dest)
    assert source.read_bytes() == dest.read_bytes()
    db.revision += 1
    with pytest.raises(ValueError):
        db.update(source, dest)
    fake = tmp_path / "corrupt.vdb"
    fake.write_bytes(source.read_bytes() + b".")
    with pytest.raises(InvalidSignature):
        db.update(fake, dest)
    assert source.read_bytes() == dest.read_bytes()


def test_image(tmp_path, monkeypatch):
    a = tmp_path / "record.img"
    b = tmp_path / "ref.img"
    data = bytes(440) + b"sample" + bytes(66)
    a.write_bytes(data)
    b.write_bytes(b"ref" + bytes(507) + b"\x55\xaa")
    monkeypatch.setattr(vault, "require_admin", lambda: None)
    store = Storage(tmp_path / "store")
    db = demo_catalog()
    password = secrets.token_hex(18)
    try:
        record = Scanner(db).run([a], boot=True)
        report = store.finish(db, "Образ сектора", [a], stamp(), record)
        a.write_bytes(bytes(512))
        with pytest.raises(ValueError, match="изменилось"):
            win.rebuild_image(a, b, store, report, password)
        assert not vault.entries(store)
        a.write_bytes(data)
        uid, result = win.rebuild_image(a, b, store, report, password)
        assert a.read_bytes() == data
        assert result.read_bytes() == b.read_bytes()[:440] + data[440:510] + b"\x55\xaa"
        assert not vault.baselines(store)
        assert (store.vault / (uid + ".vqr")).read_bytes().startswith(b"VQR1")
        assert vault.release(store, uid, password).read_bytes() == data
    finally:
        store.close()


def test_plan(monkeypatch, tmp_path):
    db = demo_catalog()
    root = examples(tmp_path)
    for var in ["APPDATA", "ProgramData", "TEMP", "TMP", "SystemRoot"]:
        monkeypatch.setenv(var, str(root))
    file = root / "a.exe"
    file.write_bytes(b"VERDICT-SVM-CHECK-01")
    for src in ["services", "processes", "consumers", "startup_registry", "tasks"]:
        monkeypatch.setattr(win, src, lambda *args: [f'"{file}" /flag', None])
    result = win.run_system(Scanner(db), win.QUICK, False)
    assert result.checked >= 7 and result.skipped and result.hits
    monkeypatch.setattr(win, "drives", lambda: [root])
    assert win.run_system(Scanner(db), win.FULL, False).checked == 7
    assert not win.executable(r"\\server\foo\file.exe")
    assert win.executable(r"\SystemRoot\test.sys") == root / "test.sys"
    assert len(win.quick_plan(result, lambda: False, True)) >= 6


def test_device_mock(monkeypatch):
    calls = []
    device = r"\\.\PhysicalDrive2"

    def query(q):
        if "DiskPartition" in q:
            return [Obj(DiskIndex=2, StartingOffset=4096, Bootable=True)]
        return [Obj(DeviceID=device, Index=2, BytesPerSector=4096)]

    monkeypatch.setattr(win.win32com.client, "GetObject", lambda p: Obj(ExecQuery=query))

    def create(path, access, *args):
        assert access == win.win32file.GENERIC_READ and path == device
        return Obj(Close=lambda: None)

    monkeypatch.setattr(win.win32file, "CreateFile", create)
    monkeypatch.setattr(win.win32file, "SetFilePointer", lambda h, o, f: calls.append(o))
    monkeypatch.setattr(
        win.win32file, "ReadFile", lambda h, n: (0, bytes(510) + b"\x55\xaa" + bytes(n - 512))
    )
    result = win.run_system(Scanner(demo_catalog()), win.BOOT, True)
    assert calls == [0, 4096] and result.checked == 2 and not result.hits
    with pytest.raises(ValueError):
        win.read_record("other", 0, 512)


def test_external_vault(tmp_path, monkeypatch):
    db = demo_catalog()
    data = secrets.token_bytes(53)
    digest = sha256(data).hexdigest()
    db.hashes[digest] = "Lab.Indicator"
    db.sources[digest] = "Тест"
    src = tmp_path / "data.txt"
    src.write_bytes(data)
    s = Storage(tmp_path / "store")
    try:
        r = s.finish(db, "Выборочная", [src], stamp(), Scanner(db).run([src]))
        hit = r["result"]["hits"][0]
        password = secrets.token_hex(14)
        with monkeypatch.context() as limited:
            limited.setattr(win, "elevated", lambda: False)
            with pytest.raises(ValueError, match="администратора"):
                vault.isolate(s, r, hit, password, db)
            assert src.read_bytes() == data and not s.vault.exists() and not s.configured
        # Моделируем разрешение только в пределах временной папки теста.
        monkeypatch.setattr(vault, "require_admin", lambda: None)
        del db.hashes[digest]
        with pytest.raises(ValueError):
            vault.isolate(s, r, hit, password, db)
        assert src.read_bytes() == data
        db.hashes[digest] = hit["name"]
        uid = vault.isolate(s, r, hit, password, db)
        assert not src.exists()
        vault.release(s, uid, password)
        assert src.read_bytes() == data
    finally:
        s.close()
