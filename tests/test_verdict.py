"""Проверки на искусственных данных в отдельном временном каталоге."""

import io
import json
import os
import secrets
import shutil
import struct
import time
import zipfile
from hashlib import sha256
from pathlib import Path

import py7zr
import pytest
from cryptography.exceptions import InvalidSignature
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QApplication, QDialog

from verdict import vault
from verdict.catalog import Catalog
from verdict.samples import demo_catalog, examples, sectors
from verdict.scan import Scanner, local, safe_member
from verdict.storage import Storage, as_html, stamp
from verdict.ui import Window


@pytest.fixture
def db():
    return demo_catalog()


@pytest.fixture
def store(tmp_path):
    s = Storage(tmp_path / "data")
    yield s
    s.close()


def test_exercise(db, tmp_path):
    p = examples(tmp_path)
    before = {f: f.read_bytes() for f in p.iterdir()}
    r = Scanner(db).run([p])
    assert (r.checked, r.skipped, len(r.hits)) == (6, 0, 3)
    assert sorted(x.method for x in r.hits) == ["SHA-256", "SHA-256", "YARA"]
    assert len([x for x in r.hits if x.kind == "Вложение"]) == 1
    assert {f: f.read_bytes() for f in p.iterdir()} == before


def test_exclusions(db, tmp_path):
    p = examples(tmp_path)
    h = sha256((p / "Контроль.txt").read_bytes()).hexdigest()
    r = Scanner(db, exclude=[p / "Маркер.txt"], hashes=[h]).run([p])
    assert r.checked == 3 and r.skipped == 3 and not r.hits


def test_cancel(db, tmp_path):
    result = Scanner(db, cancel=lambda: True).run([tmp_path])
    assert result.stopped and result.checked == 0


def test_limits(db, tmp_path, monkeypatch):
    monkeypatch.setattr("verdict.scan.YARA_LIMIT", 8 * 1024**2)
    with (tmp_path / "big").open("wb") as f:
        f.truncate(8 * 1024**2 + 1)
    (tmp_path / "clean.txt").write_text("plain")
    result = Scanner(db).run([tmp_path, tmp_path / "missing"])
    assert result.skipped == 2 and result.checked == 1 and not result.hits


@pytest.mark.parametrize(
    "bad",
    [
        r"\\.\PhysicalDrive0",
        r"\\localhost\share",
        r"C:\file:alternate",
        "relative",
        r"C:\..\temp",
        r"C:\NUL",
    ],
)
def test_local_only(bad):
    with pytest.raises(ValueError):
        local(Path(bad))


@pytest.mark.parametrize(
    "bad", ["../note.txt", "a/../../z", "C:/x", "/etc/test", "CON", "name:stream"]
)
def test_safe_names(bad):
    assert not safe_member(bad)


def zipped(title, content):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(title, content)
    return buf.getvalue()


@pytest.mark.parametrize(
    "data", [b"invalid", zipped("../escape.txt", b"x"), zipped("big", bytes(256000))]
)
def test_bad_zip(db, tmp_path, data):
    p = tmp_path / "bad.zip"
    p.write_bytes(data)
    r = Scanner(db).run([p])
    assert r.skipped == 1 and not (tmp_path / "escape.txt").exists()


@pytest.mark.parametrize("n,found", [(5, 1), (6, 0)])
def test_depth(db, tmp_path, n, found):
    data = b"VERDICT-SVM-CHECK-01"
    for i in range(n):
        data = zipped("a.txt" if i == 0 else "a.zip", data)
    p = tmp_path / "outer.zip"
    p.write_bytes(data)
    r = Scanner(db).run([p])
    assert len(r.hits) == found and r.skipped == 1 - found


def test_7z(db, tmp_path):
    p = examples(tmp_path)
    target = tmp_path / "a.7z"
    with py7zr.SevenZipFile(target, "w") as archive:
        archive.write(p / "Контроль.txt", "object.txt")
    r = Scanner(db).run([target])
    if not (Path(os.environ["SystemRoot"]) / "System32/archiveint.dll").exists():
        assert r.skipped
    else:
        assert r.checked == 2 and r.hits[0].kind == "Вложение"


def test_sector(db, tmp_path):
    sectors(tmp_path)
    files = list(tmp_path.iterdir())
    before = [p.read_bytes() for p in files]
    r = Scanner(db).run(files, True)
    assert r.checked == 3 and {h.name for h in r.hits} == {"Нет подписи 55 AA", "Test.Boot.01"}
    assert [p.read_bytes() for p in files] == before


def test_vbr_and_protective_mbr(db, tmp_path):
    p = tmp_path / "sector.img"
    p.write_bytes(b"abcNTFS    " + bytes(499) + b"\x55\xaa")
    assert Scanner(db).run([p], True).details[0].startswith("VBR")
    data = bytearray(512)
    data[-2:] = b"\x55\xaa"
    data[450] = 238
    struct.pack_into("<II", data, 454, 1, 1000)
    p.write_bytes(data)
    r = Scanner(db).run([p], True)
    assert "Защитная MBR" in r.details[0] and not r.hits
    data[466] = 7
    struct.pack_into("<II", data, 470, 5, 20)
    p.write_bytes(data)
    assert "Пересечение" in Scanner(db).run([p], True).hits[0].name
    p.write_bytes(bytes(60))
    assert Scanner(db).run([p], True).skipped == 1


@pytest.mark.parametrize("name", ["signatures.sqlite", "rules.yar", "rules.yar.sig"])
def test_signature(tmp_path, name):
    folder = tmp_path / "assets"
    shutil.copytree("assets", folder)
    p = folder / name
    p.write_bytes(p.read_bytes() + b"x")
    with pytest.raises(InvalidSignature):
        Catalog(folder)


def test_log(store):
    store.log("Тест")
    assert store.valid()
    store.con.execute("UPDATE events SET payload='changed' WHERE seq=1")
    assert not store.valid()


def test_reports(db, store):
    p = examples(store.lab)
    result = Scanner(db).run([p])
    result.hits[0].path = "<script>alert(1)</script>"
    result.skip("<a>", "<html>")
    report = store.finish(db, "Сеанс", [p], stamp(), result)
    assert store.read(report["id"]) == report
    assert "<script>" not in as_html(report) and "&lt;script&gt;" in as_html(report)
    assert json.loads(next(store.reports.glob("*.json")).read_text(encoding="utf8")) == report
    assert next(store.reports.glob("*.html")).read_text(encoding="utf8") == as_html(report)


def sample_report(db, store):
    p = examples(store.lab) / "Контроль.txt"
    report = store.finish(db, "Тест", [p], stamp(), Scanner(db).run([p]))
    return p, report, report["result"]["hits"][0]


def test_vault(db, store):
    pw = secrets.token_urlsafe(16)
    p, r, h = sample_report(db, store)
    original = p.read_bytes()
    uid = vault.isolate(store, r, h, pw)
    obj = store.demo_vault / (uid + ".vqr")
    assert not p.exists() and original not in obj.read_bytes()
    with pytest.raises(ValueError, match="пароль"):
        vault.release(store, uid, pw + "x")
    assert obj.exists() and not p.exists()
    blob = obj.read_bytes()
    obj.write_bytes(blob[:33] + bytes([blob[33] ^ 1]) + blob[34:])
    with pytest.raises(ValueError, match="Имитовставка"):
        vault.release(store, uid, pw)
    assert obj.exists() and not p.exists()
    obj.write_bytes(blob)
    p.write_bytes(b"keep")
    with pytest.raises(ValueError, match="занят"):
        vault.release(store, uid, pw)
    assert p.read_bytes() == b"keep"
    p.unlink()
    vault.release(store, uid, pw)
    assert p.read_bytes() == original and not obj.exists() and not vault.entries(store)
    assert store.read(r["id"])["result"]["hits"][0]["action"] == "Восстановлено"
    assert all(pw not in str(e) for e in store.recent())


def test_delete(db, store):
    pw = secrets.token_hex(16)
    p, r, h = sample_report(db, store)
    uid = vault.isolate(store, r, h, pw)
    vault.release(store, uid, pw, delete=True)
    assert not p.exists() and not vault.entries(store) and not list(store.demo_vault.iterdir())


def test_protect_source(db, store, tmp_path):
    p, r, h = sample_report(db, store)
    pw = secrets.token_hex(16)
    with pytest.raises(ValueError):
        store.authenticate(pw[:5], True)
    p.write_bytes(b"changed")
    with pytest.raises(ValueError):
        vault.isolate(store, r, h, pw)
    assert p.read_bytes() == b"changed"
    h["path"] = str(tmp_path / "Контроль.txt")
    with pytest.raises(ValueError):
        vault.location(store, h)


def test_ui(db, tmp_path):
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    w = Window(db, Storage(tmp_path / "data"))
    w.setAttribute(Qt.WA_DontShowOnScreen)
    w.show()
    w.demo.click()
    deadline = time.monotonic() + 15
    while w.job and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.005)
    assert not w.job and w.results.rowCount() == 3
    assert w.details_btn.isEnabled()

    def close_dialog():
        for dialog in app.topLevelWidgets():
            if isinstance(dialog, QDialog):
                dialog.accept()

    QTimer.singleShot(100, close_dialog)
    w.details()
    w.goto(2)
    assert w.reports.rowCount() == 1
    w.open_report()
    assert w.results.rowCount() == 3
    w.goto(1)
    assert w.objects.rowCount() == 0
    w.goto(3)
    assert w.logs.rowCount() >= 5
    w.goto(4)
    w.exceptions.setPlainText(str(tmp_path))
    w.password = lambda: secrets.token_hex(16)
    w.configure()
    assert w.paths == [tmp_path]
    w.close()


def test_rar_store(db, tmp_path):
    """Минимальный контрольный архив RAR с текстовой записью без сжатия."""
    from zlib import crc32

    def header(kind, flags, contents):
        h = struct.pack("<BHH", kind, flags, len(contents) + 7) + contents
        return struct.pack("<H", crc32(h) & 65535) + h

    data = b"VERDICT-SVM-CHECK-01"
    name = b"test.txt"
    main = header(0x73, 0, bytes(6))
    entry = header(
        0x74,
        0x8000,
        struct.pack("<IIBIIBBHI", len(data), len(data), 2, crc32(data), 0, 20, 48, len(name), 32)
        + name,
    )
    path = tmp_path / "test.rar"
    path.write_bytes(b"Rar!\x1a\x07\x00" + main + entry + data + header(0x7B, 0, b""))
    result = Scanner(db).run([path])
    assert result.checked == 2 and result.hits[0].kind == "Вложение", result


def test_kuznechik_vectors():
    """Проверка CTR и имитовставки на контрольном примере ГОСТ 34.13."""
    key = bytearray.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
    iv = bytes.fromhex("1234567890abcef0")
    plain = bytes.fromhex(
        "1122334455667700ffeeddccbbaa9988"
        "00112233445566778899aabbcceeff0a"
        "112233445566778899aabbcceeff0a00"
        "2233445566778899aabbcceeff0a0011"
    )
    expected = bytes.fromhex(
        "f195d8bec10ed1dbd57b5fa240bda1b8"
        "85eee733f6a13e5df33ce4b33c45dee4"
        "a5eae88be6356ed3d5e877f13564a3a5"
        "cb91fab1f20cbab6d1c6d15820bdba73"
    )
    assert vault.transform(key, iv, plain) == expected
    assert vault.tag(key, plain)[:8].hex() == "336f4d296059fbe3"


def test_packaged_signature(monkeypatch, tmp_path):
    """Подписанный EXE проверяется как данные, без запуска."""
    import sys

    folder = Path("Сборка/1.0-AI/Verdict100")
    exe = folder / "Verdict.exe"
    if not exe.exists():
        pytest.skip("Сначала нужна готовая сборка")
    monkeypatch.setattr(sys, "executable", str(exe))
    assert Catalog(folder, True).version == "SVM-06"
    import ssl

    from PyInstaller.archive.readers import CArchiveReader

    package = CArchiveReader(str(exe))
    for rejected in Path(ssl.__file__).parent.glob("*-rejected-cas.pem"):
        if not rejected.is_file():
            continue
        assert package.extract(rejected.name) == rejected.read_bytes()
    frozen = package.open_embedded_archive("PYZ.pyz")
    assert "win32timezone" in frozen.toc
    wrong = tmp_path / "wrong.bin"
    wrong.write_bytes(b"incorrect")
    monkeypatch.setattr(sys, "executable", str(wrong))
    with pytest.raises(InvalidSignature):
        Catalog(folder, True)


def test_persistent_store(db, tmp_path):
    s = Storage(tmp_path / "history")
    p, r, h = sample_report(db, s)
    s.close()
    s = Storage(tmp_path / "history")
    assert s.read(r["id"]) == r
    assert s.valid()
    s.close()


def test_symlink(db, tmp_path, monkeypatch):
    target = tmp_path / "file.txt"
    target.write_bytes(b"VERDICT-SVM-CHECK-01")
    shortcut = tmp_path / "link.txt"
    try:
        shortcut.symlink_to(target)
    except OSError:
        # У непривилегированного пользователя воспроизводим атрибут NTFS.
        import stat
        from types import SimpleNamespace

        shortcut.write_bytes(target.read_bytes())
        original = Path.lstat

        def attributes(path):
            if path == shortcut:
                return SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return original(path)

        monkeypatch.setattr(Path, "lstat", attributes)
    r = Scanner(db).run([shortcut])
    assert not r.hits and r.skipped == 1


def test_readonly_manual_folder(db, tmp_path, store):
    other = examples(tmp_path)
    r = Scanner(db).run([other])
    for h in r.hits:
        with pytest.raises(ValueError):
            vault.location(store, vars(h))
