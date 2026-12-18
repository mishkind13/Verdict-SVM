"""Проверка содержимого и отказов на безопасном наборе ZIP, RAR и 7z."""

import os
import zipfile
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import pytest
import rarfile
from PySide6.QtWidgets import QApplication, QTabWidget

from tools.lab_containers import FIXTURES, KNOWN, bad_solid, samples, seven, store_rar
from verdict import containers, metrics, scan
from verdict.report_view import ResultsDialog
from verdict.samples import demo_catalog
from verdict.storage import Storage, as_html

NATIVE = (Path(os.environ["SystemRoot"]) / "System32" / "archiveint.dll").exists()


def run(path):
    return scan.Scanner(demo_catalog()).run([path])


@pytest.mark.parametrize("cut", [1, 3, 5, 6, 8])
def test_cancel_mixed_and_repeat(tmp_path, cut):
    """Прервать ZIP с RAR, 7z и внутренним ZIP. Проверить новый проход и порядок."""
    path = tmp_path / "combined.zip"
    with zipfile.ZipFile(path, "x", zipfile.ZIP_DEFLATED) as z:
        z.writestr("texts.rar", store_rar([("a.txt", KNOWN), ("b.txt", KNOWN)]))
        z.writestr("nested.7z", seven())
        z.writestr("end.txt", KNOWN)
    original = path.read_bytes()
    sc = scan.Scanner(demo_catalog(), lambda: sc.result.members_checked >= cut)
    partial = sc.run([path])
    assert partial.stopped and partial.members_checked == cut and not partial.skipped
    assert partial.checked == cut + 1
    complete = run(path)
    assert complete.checked == 10 and complete.members_checked == 9
    assert not complete.stopped and complete.skipped == 0
    assert set(complete.archive_formats) == {"zip", "rar", "7zip"}
    assert [h.path.split(" → ")[-1] for h in complete.hits if h.method == "SHA-256"] == [
        "a.txt",
        "b.txt",
        "last.txt",
        "end.txt",
    ]
    assert original == path.read_bytes() and list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("name", ["rar3-subdirs", "rar5-subdirs"])
def test_stored_no_dll(name, tmp_path, monkeypatch):
    file = tmp_path / "stored.rar"
    file.write_bytes((FIXTURES / (name + ".rar")).read_bytes())
    monkeypatch.setattr(containers, "decoded", lambda *a: pytest.fail("decoder"))
    with patch.object(rarfile, "tool_setup", side_effect=AssertionError):
        r = run(file)
    assert r.checked == 5 and not r.skipped
    assert r.archive_formats["rar"] == {"seen": 1, "limited": 0, "members": 4, "bytes": 25}
    assert list(tmp_path.iterdir()) == [file]


@pytest.mark.parametrize("name", ["rar3-solid", "seektest", "rar5-solid", "rar5-crc", "rar5-blake"])
def test_compressed(name, tmp_path):
    file = tmp_path / "test.dat"
    file.write_bytes((FIXTURES / (name + ".rar")).read_bytes())
    r = run(file)
    assert r.checked == 3 and r.members_checked == 2 and not r.skipped
    assert r.archive_formats["rar"]["bytes"] == 4096


@pytest.mark.parametrize("name", ["rar5-hpsw", "rar5-psw"])
def test_encrypted(name, tmp_path, monkeypatch):
    file = tmp_path / "secret.rar"
    file.write_bytes((FIXTURES / (name + ".rar")).read_bytes())
    monkeypatch.setattr(containers, "decoded", lambda *a: pytest.fail("decoder"))
    r = run(file)
    assert r.checked == r.skipped == 1 and "Зашифр" in r.errors[0][1]


@pytest.mark.parametrize(
    "bad", ["../sample.txt", "NUL/first.txt", "dir./test", "a /note", "a\n.txt", "*.txt"]
)
def test_bad_entry_keeps_next(bad, tmp_path):
    file = tmp_path / "bad.rar"
    file.write_bytes(store_rar([(bad, KNOWN), ("normal.txt", KNOWN)]))
    r = run(file)
    assert r.checked == 2 and r.skipped == 1 and len(r.hits) == 1
    assert r.hits[0].path.endswith("normal.txt")
    assert bad not in r.errors[0][0]


def test_crc_following(tmp_path):
    _, bad = samples(tmp_path)
    r = run(bad / "Partial.rar")
    assert r.members_checked == 2 and r.members_skipped == r.skipped == 1
    assert r.errors[0][0].endswith("bad.txt") and "CRC32" in r.errors[0][1]
    assert r.hits[0].path.endswith("last.txt")


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"invalid",
        rarfile.RAR_ID,
        rarfile.RAR5_ID + b"\xff" * 128,
        store_rar([("sample", KNOWN)])[:-1],
        store_rar([]) + b"extra",
    ],
)
def test_incomplete_rar(blob, tmp_path):
    file = tmp_path / "short.rar"
    file.write_bytes(blob)
    r = run(file)
    assert r.skipped == 1 and r.archive_formats["rar"]["limited"] == 1


@pytest.mark.parametrize("offset", [0, 9, 13, 28, -1])
def test_bad_seven_header(offset, tmp_path, monkeypatch):
    file = tmp_path / "wrong.7z"
    data = bytearray(seven())
    data[offset] ^= 1
    file.write_bytes(data)
    monkeypatch.setattr(containers, "decoded", lambda *a: pytest.fail("decoder"))
    r = run(file)
    assert r.skipped == 1 and r.checked == 1 and not r.hits
    assert "7z" in r.errors[0][1]


def test_quota_and_cancel():
    data = store_rar([("a.txt", KNOWN), ("b.txt", KNOWN)])
    with pytest.raises(ValueError):
        containers.rar_index(data, 1, 65536, lambda: False)
    with pytest.raises(ValueError):
        containers.rar_index(data, 50, 12, lambda: False)
    with pytest.raises(ValueError):
        containers.seven_header(seven(), 1)
    assert not list(containers.members(data, "rar", 30, 65536, lambda: True))


def test_nested_limit(tmp_path):
    file = tmp_path / "nested.zip"
    with zipfile.ZipFile(file, "x") as z:
        z.writestr("data.rar", store_rar([("first", KNOWN)]).replace(KNOWN, bytes(len(KNOWN))))
    r = run(file)
    assert r.skipped == 1 and r.members_checked == 1
    assert r.archive_formats["zip"]["limited"] == r.archive_formats["rar"]["limited"] == 1
    assert len(r.archive_issues) == 1


@pytest.mark.parametrize(
    "fixture", ["seektest", "rar3-solid", "rar5-solid", "rar5-blake", "rar5-crc"]
)
def test_native_missing(tmp_path, monkeypatch, fixture):
    monkeypatch.setattr(containers.win32api, "GetSystemDirectory", lambda: str(tmp_path))
    data = (FIXTURES / (fixture + ".rar")).read_bytes()
    kind, headers = containers.rar_index(data, 8192, 2**21, lambda: False)
    entries = containers.native(data, kind, 8192, lambda: False)
    actual = [
        (title, len(b"".join(containers.verified(h, blocks))))
        for h, (title, _, blocks) in zip(headers, entries, strict=True)
    ]
    assert actual == [("stest1.txt", 2048), ("stest2.txt", 2048)]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("damage", ["none", "crc", "data"])
def test_continuous(tmp_path, damage):
    path = tmp_path / "text.rar"
    raw = bytearray((FIXTURES / "rar3-solid.rar").read_bytes())
    if damage == "crc":
        raw = bad_solid()
    if damage == "data":
        raw[200] ^= 1
    path.write_bytes(raw)
    db = demo_catalog()
    db.hashes["2eaebb4c18cdef7f20089f8a2fa3475bc59c2a193f66e2f1513609a4bef13e22"] = "Test.Hash.Txt"
    r = scan.Scanner(db).run([path])
    total = 2 if damage == "none" else 1
    assert r.members_checked == len(r.hits) == total
    assert [h.path.split(" → ")[-1] for h in r.hits] == ["stest1.txt", "stest2.txt"][:total]
    assert r.decoder_runs == 1 and r.decoder_timeouts == 0
    assert r.skipped == r.members_skipped == 2 - total
    if damage == "crc":
        assert "сумм" in r.errors[0][1] or "CRC" in r.errors[0][1]
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == raw


def test_formats_ui_and_exports(tmp_path):
    good, bad = samples(tmp_path)
    r = run(good)
    if NATIVE:
        assert r.checked == 36 and r.archives_seen == 12 and not r.skipped
        assert len(r.hits) == 2 and r.members_checked == 27
        assert all(hit.digest == sha256(KNOWN).hexdigest() for hit in r.hits)
        assert any("nested.7z" in hit.path for hit in r.hits)
    assert sum(s["seen"] for s in r.archive_formats.values()) == r.archives_seen
    assert sum(s["members"] for s in r.archive_formats.values()) == r.members_checked
    assert run(bad).skipped >= 5
    store = Storage(tmp_path / "data")
    try:
        doc = store.finish(demo_catalog(), "Серия", [good], "scan", r)
        assert store.read(doc["id"])["result"]["archive_formats"] == r.archive_formats
        assert "Проверка содержимого архивов" in as_html(doc)
    finally:
        store.close()
    app = QApplication.instance() or QApplication([])
    dlg = ResultsDialog(None, asdict(r))
    tabs = dlg.findChild(QTabWidget)
    assert tabs.tabText(tabs.count() - 1) == "Форматы"
    dlg.close()
    app.processEvents()


def test_small_units():
    assert metrics.volume(52) == "52 Б"
    assert metrics.duration(0.000081) == "0.081 мс"
    assert not list(metrics.formats({}))


@pytest.mark.parametrize(
    "crc,blake,message",
    [(None, None, "отсутствует"), (123, None, "CRC32"), (None, bytes(32), "BLAKE2sp")],
)
def test_require_integrity(crc, blake, message):
    h = rarfile.Rar5FileInfo()
    h.CRC = crc
    h.blake2sp_hash = blake
    with pytest.raises(ValueError, match=message):
        list(containers.verified(h, [b"test"]))


def test_reject_inconsistent_size():
    h = rarfile.Rar3Info()
    h.file_size = 7
    h.compress_size = 8
    with pytest.raises(ValueError, match="размеры"):
        list(containers.stored(b"", h))


@pytest.mark.parametrize("err", [-20, 65537, None])
def test_native_invalid_response(monkeypatch, err):
    if not NATIVE:
        pytest.skip("Не установлен системный модуль архивов")
    monkeypatch.setenv(
        "LIBARCHIVE", str(Path(os.environ["SystemRoot"]) / "System32" / "archiveint.dll")
    )
    from libarchive import ffi
    from libarchive.exception import ArchiveError

    def fake(*args):
        if err is None:
            raise ArchiveError("test")
        return err

    monkeypatch.setattr(ffi, "read_data", fake)
    with pytest.raises(ValueError, match="Ошибка"):
        list(containers.strict_blocks(None))


@pytest.mark.parametrize("defect", ["size", "name", "missing", "extra"])
def test_verify_decoder_order(defect, tmp_path, monkeypatch):
    file = tmp_path / "read.rar"
    data = (FIXTURES / "rar5-crc.rar").read_bytes()
    file.write_bytes(data)
    _, files = containers.rar_index(data, 8192, 2**21, lambda: False)
    text = b"".join(containers.stored(data, files[1]))

    def records(*args):
        for h in files:
            if defect == "missing":
                return
            name = "other" if defect == "name" else h.filename
            yield name, h.file_size + int(defect == "size"), iter([text])
        if defect == "extra":
            yield "other", 0, iter([])

    monkeypatch.setattr(containers, "decoded", records)
    r = run(file)
    assert r.skipped == 1 and r.archive_formats["rar"]["limited"] == 1
    assert r.members_checked == (2 if defect == "extra" else 0)


@pytest.mark.parametrize(
    "flags,expected", [(1, "Многотомный"), (128, "Зашифрованы"), (2, "комментарии")]
)
def test_unsupported_main_flags(tmp_path, flags, expected):
    from tools.lab_archives import header

    file = tmp_path / "unsupported.rar"
    file.write_bytes(rarfile.RAR_ID + header(0x73, flags, bytes(6)) + header(0x7B, 0, b""))
    r = run(file)
    assert r.checked == 1 and r.skipped == 1 and expected in r.errors[0][1]


def test_nested_five_levels(tmp_path):
    file = tmp_path / "chain.rar"
    body = store_rar([("leaf.txt", KNOWN)])
    for _ in range(4):
        body = store_rar([("level.rar", body)])
    file.write_bytes(body)
    r = run(file)
    assert len(r.hits) == 1 and r.members_checked == r.archives_seen == 5
    file.write_bytes(store_rar([("last.rar", body)]))
    r = run(file)
    assert not r.hits and r.skipped == 1 and r.archives_seen == 6
    assert r.archive_formats["rar"]["limited"] == 6


def test_native_abort_recorded(tmp_path, monkeypatch):
    file = tmp_path / "partial.7z"
    file.write_bytes(seven())

    def error():
        yield b"x"
        raise ValueError("Отказ декодера")

    def fake(*args):
        yield "read.txt", 4, error()
        pytest.fail("После отказа поток нельзя продолжать")

    monkeypatch.setattr(containers, "decoded", fake)
    r = run(file)
    assert not r.members_checked and r.members_skipped == 1 and r.skipped == 1
    assert r.errors[0][0].endswith("read.txt")


@pytest.mark.parametrize("stop", [0, 37])
def test_long_solid(tmp_path, stop):
    import rars

    builder = rars.RarBuilder(version="rar29", solid=True)
    for i in range(256):
        builder.add_bytes(KNOWN, f"text-{i}.txt")
    path = tmp_path / "chain.rar"
    path.write_bytes(builder.to_bytes())
    scanner = scan.Scanner(
        demo_catalog(), lambda: bool(stop and scanner.result.members_checked >= stop)
    )
    result = scanner.run([path])
    assert len(result.hits) == result.members_checked == (stop or 256)
    assert result.stopped == bool(stop)
    assert result.decoder_runs == 1 and not result.decoder_timeouts and not result.skipped
    assert list(tmp_path.iterdir()) == [path]
