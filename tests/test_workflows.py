"""Проверки сценариев GUI и зашифрованной копии на синтетических данных."""

import secrets
import time
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from verdict import system, vault
from verdict.catalog import Catalog
from verdict.samples import demo_catalog, examples
from verdict.scan import Result, inspect_sector
from verdict.storage import Storage, as_html, stamp
from verdict.ui import Window


def test_reserve(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "require_admin", lambda: None)
    db = demo_catalog()
    s = Storage(tmp_path / "store")
    label = "Диск 0 · MBR"
    data = bytes(510) + b"\x55\xaa"
    pw = secrets.token_hex(16)
    try:
        result = Result()
        inspect_sector(label, data, db, result, True)
        report = s.finish(db, system.BOOT, [system.BOOT], stamp(), result)
        assert result.sectors[label] in as_html(report)
        with pytest.raises(ValueError):
            vault.reserve(s, report, {label: bytes(512)}, pw)
        vault.reserve(s, report, {label: data}, pw)
        uid = vault.entries(s)[0]["id"]
        assert vault.baselines(s) == result.sectors
        check = Result()
        inspect_sector(label, b"a" + data[1:], db, check, True, baseline=vault.baselines(s)[label])
        assert "Изменение" in check.hits[0].name
        inspect_sector(label, data, db, check, True, baseline=vault.baselines(s)[label])
        assert len(check.hits) == 1
        restored = vault.release(s, uid, pw)
        assert restored.parent == s.reports and restored.suffix == ".img"
        assert restored.read_bytes() == data and vault.baselines(s) == result.sectors
        with pytest.raises(ValueError):
            vault.release(s, uid, pw)
        vault.release(s, uid, pw, delete=True)
        assert not vault.baselines(s) and restored.read_bytes() == data
    finally:
        s.close()


def test_ui_modes(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    w = Window(Catalog(Path("assets")), Storage(tmp_path / "data"))
    w.setAttribute(Qt.WA_DontShowOnScreen)
    w.show()

    def finish():
        until = time.monotonic() + 15
        while w.job and time.monotonic() < until:
            app.processEvents()
            time.sleep(0.005)
        assert not w.job

    root = examples(tmp_path)
    monkeypatch.setattr(system, "drives", lambda: [root])
    monkeypatch.setattr(system, "quick_plan", lambda *a: {root: "Тест"})

    def mock_device(scanner, admin):
        assert admin
        label = "Диск 0 · MBR"
        scanner.records[label] = bytes(510) + b"\x55\xaa"
        inspect_sector(label, scanner.records[label], scanner.db, scanner.result, True)

    monkeypatch.setattr(system, "disk_records", mock_device)
    seen = []

    def message(text, question=False):
        seen.append(text)
        return True

    w.message = message
    w.admin = False
    w.modes[2].click()
    w.start.click()
    assert "администратора" in seen[-1] and not w.job
    w.admin = True
    for i, mode in enumerate([system.QUICK, system.FULL, system.BOOT]):
        w.modes[i].click()
        w.start.click()
        finish()
        assert w.report["mode"] == mode and not w.report["result"]["hits"]
    assert w.image_btn.isVisible() and w.records
    w.demo.click()
    finish()
    assert not w.records and not w.image_btn.isVisible() and w.results.rowCount() == 3
    w.details = lambda: None
    w.analyze.click()
    finish()
    assert w.selected()["analysis"]["mode"] == "Встроенная нейросеть"
    assert w.selected()["analysis"]["simulation"]
    w.modes[1].click()
    assert "DEMO" not in w.notice.text()
    w.close()
