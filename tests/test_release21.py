"""Память, восстановление после ошибки обновления и отказ проверки резерва."""

import secrets
from dataclasses import asdict
from pathlib import Path
from unittest.mock import Mock

import pytest
from cryptography.exceptions import InvalidSignature
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QFileDialog

from verdict import memory, metrics, scan, system, vault
from verdict.catalog import Catalog
from verdict.samples import demo_catalog, sectors
from verdict.storage import Storage, stamp
from verdict.ui import Window


@pytest.mark.parametrize(
    "sample,peak,errors,expected",
    [
        (511_999_999, 512_000_000, 0, "within"),
        (512_000_000, 512_000_001, 0, "uncertain"),
        (512_000_001, 520_000_000, 0, "exceeded"),
        (513_000_000, 515_000_000, 1, "exceeded"),
        (0, 100, 0, "incomplete"),
        (200, 190, 0, "incomplete"),
        (180, 190, 1, "incomplete"),
    ],
)
def test_memory_status(sample, peak, errors, expected):
    result = scan.Result(
        sampled_peak=sample,
        memory_samples=int(bool(sample)),
        memory_errors=errors,
        peak_bytes=peak,
        memory_limit=memory.TOTAL_LIMIT,
    )
    result.memory_status = metrics.memory_status(result)
    assert result.memory_status == expected
    assert "512 МБ" in " ".join(metrics.lines(asdict(result)))
    result.decoder_unmeasured = True
    if expected != "exceeded":
        assert metrics.memory_status(result) == "incomplete"


@pytest.mark.parametrize(
    "maximum,flag,success",
    [
        (memory.WORKING_SET, 4, True),
        (memory.WORKING_SET - 4096, 4, True),
        (memory.WORKING_SET + 4096, 4, False),
        (memory.WORKING_SET, 0, False),
    ],
)
def test_quota_readback(monkeypatch, maximum, flag, success):
    api = Mock()
    states = iter([(2**30, 0), (maximum, flag)])

    def get(handle, low, high, flags):
        high._obj.value, flags._obj.value = next(states)
        return True

    api.GetProcessWorkingSetSizeEx.side_effect = get
    api.SetProcessWorkingSetSizeEx.return_value = True
    monkeypatch.setattr(memory.ct, "WinDLL", Mock(return_value=api))
    assert memory.bound_memory() is success


def test_lazy_scan(tmp_path, monkeypatch):
    folder = tmp_path / "outer"
    folder.mkdir()
    for i in range(24):
        (folder / f"{i}.txt").write_bytes(b"trial")
    scanner = scan.Scanner(demo_catalog())
    original = scanner.directory
    count = 0
    closed = False

    def stream(path):
        nonlocal count, closed
        try:
            for candidate in original(path):
                count += 1
                yield candidate
        finally:
            closed = True

    monkeypatch.setattr(scanner, "directory", stream)
    scanner.cancel = lambda: scanner.result.checked >= 1
    r = scanner.run([folder])
    assert 0 < count <= scan.READERS and closed
    assert r.stopped and r.checked == 1 and not r.skipped


def test_directory_resume(tmp_path):
    for i in range(30):
        sub = tmp_path / str(i) / "nested"
        sub.mkdir(parents=True)
        (sub / "one.txt").write_bytes(b"one")
        (sub.parent / "two.txt").write_bytes(b"two")
    result = scan.Scanner(demo_catalog()).run([tmp_path])
    assert result.checked == 60 and result.hashed_bytes == 180 and not result.skipped


def test_installed_package(tmp_path):
    db = Catalog(Path("assets"))
    path = tmp_path / "active.vdb"
    assert db.installed(path) is db
    path.mkdir()
    with pytest.raises(ValueError):
        db.installed(path)
    path.rmdir()
    data = Path("assets/Update.vdb").read_bytes()
    path.write_bytes(data[:-1])
    with pytest.raises(InvalidSignature):
        db.installed(path)
    path.write_bytes(data)
    assert db.installed(path).revision == db.revision


def test_block_and_repair(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    db = Catalog(Path("assets"))
    store = Storage(tmp_path / "data")
    dest = store.root / "active.vdb"
    dest.write_bytes(b"damaged")
    w = Window(db, store, blocked=True)
    w.setAttribute(Qt.WA_DontShowOnScreen)
    w.show()
    app.processEvents()
    w.message = Mock(return_value=True)
    try:
        assert w.pages.currentIndex() == 4 and "заблокировано" in w.base_info.text()
        w.goto(0)
        w.system_mode(system.QUICK)
        w.demo_run()
        assert not w.job and not w.targets and not w.start.isEnabled()
        w.targets = [dest]
        w.begin()
        assert not w.job and not store.summaries(1)
        w.goto(4)
        chosen = dest
        monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a: (str(chosen), ""))
        w.update_db()
        assert w.blocked and dest.read_bytes() == b"damaged"
        chosen = Path("assets/Update.vdb").resolve()
        w.update_db()
        assert not w.blocked and "Подпись проверена" in w.signature_label.text()
        assert db.installed(dest).revision == db.revision
        w.goto(0)
        w.system_mode(system.QUICK)
        assert w.mode == system.QUICK and w.start.isEnabled()
    finally:
        w.close()


def test_image_integrity_failure(tmp_path, monkeypatch):
    sectors(tmp_path)
    src, ref = tmp_path / "Broken.img", tmp_path / "Reference.img"
    original = src.read_bytes()
    store = Storage(tmp_path / "data")
    monkeypatch.setattr(vault, "require_admin", lambda: None)
    verify = vault.verify_entry

    def damaged(store, uid, password):
        path = store.vault / (uid + ".vqr")
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 1
        path.write_bytes(blob)
        return verify(store, uid, password)

    monkeypatch.setattr(vault, "verify_entry", damaged)
    try:
        db = demo_catalog()
        result = scan.Scanner(db).run([src], boot=True)
        report = store.finish(db, "Образ сектора", [src], stamp(), result)
        with pytest.raises(ValueError, match="Имитовставка"):
            system.rebuild_image(src, ref, store, report, secrets.token_hex(18))
        assert not list(store.reports.glob("*.img"))
        assert src.read_bytes() == original and store.valid()
    finally:
        store.close()
