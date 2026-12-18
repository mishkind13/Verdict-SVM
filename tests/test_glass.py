"""Проверка навигации и смены представлений в тёмной теме."""

from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QLabel

from verdict import system
from verdict.catalog import Catalog
from verdict.scan import Result
from verdict.storage import Storage
from verdict.ui import Window


@pytest.fixture
def view(tmp_path):
    app = QApplication.instance() or QApplication([])
    win = Window(Catalog(Path("assets")), Storage(tmp_path / "store"))
    win.setAttribute(Qt.WA_DontShowOnScreen)
    win.show()
    win.activateWindow()
    app.processEvents()
    yield win
    win.close()


@pytest.mark.parametrize("size", [(880, 610), (1200, 760), (1440, 900)])
def test_layout(view, size):
    view.resize(*size)
    QApplication.processEvents()
    assert view.chooser.isVisible() and not view.output.isVisible()
    assert view.last_card.isVisible() and not view.start.isEnabled()
    for control in [*view.modes, view.files, view.folder, view.boot, view.start, view.all_reports]:
        assert control.visibleRegion().boundingRect().height() >= 30
        assert control.visibleRegion().boundingRect().width() >= 80
    for i, control in enumerate(view.nav):
        control.click()
        assert view.pages.currentIndex() == i
        assert [c.isChecked() for c in view.nav] == [j == i for j in range(5)]


def test_exclusive_choice(view):
    for i, mode in enumerate([system.QUICK, system.FULL, system.BOOT]):
        QTest.mouseClick(view.modes[i], Qt.LeftButton)
        assert view.mode == mode and view.start.isEnabled() and not view.job
        assert [c.isChecked() for c in view.modes] == [j == i for j in range(3)]
    view.modes[2].click()
    assert view.modes[2].isChecked()
    view.choose(["test"])
    assert not any(c.isChecked() for c in view.modes)


def test_return_to_choices(view):
    target = Path("test")
    view.choose([target])
    r = Result(checked=37, skipped=4, review_count=2)
    doc = view.store.finish(view.db, view.mode, [target], "2026-12-15T10:20:30", r)
    view.display(doc)
    assert view.output.isVisible() and not view.chooser.isVisible()
    assert view.start.text() == "Повторить проверку"
    view.back.click()
    assert view.chooser.isVisible() and view.last_card.isVisible()
    assert "37" in view.latest.text() and "На проверку 2" in view.latest.text()
    assert not view.start.isEnabled() and not view.targets
    view.all_reports.click()
    assert view.pages.currentIndex() == 2 and view.reports.rowCount() == 1
    view.open_saved.click()
    assert view.output.isVisible() and view.report == doc


def test_shortcuts(view, monkeypatch):
    view.nav[0].setFocus()
    QTest.keyClick(view, Qt.Key_F7)
    assert view.mode == system.QUICK
    view.display(view.store.prepare(view.db, view.mode, ["t"], "2026-12-15", Result()))
    QTest.keyClick(view, Qt.Key_F8)
    assert view.mode == system.FULL and view.chooser.isVisible()
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", lambda *a: (["sample.txt"], ""))
    QTest.keyClick(view, Qt.Key_O, Qt.ControlModifier)
    assert view.targets == [Path("sample.txt")]
    view.goto(3)
    QTest.keyClick(view, Qt.Key_F7)
    assert view.targets == [Path("sample.txt")]


def test_empty_tables(view):
    view.goto(1)
    assert not view.remove_button.isEnabled() and not view.restore_button.isEnabled()
    assert not view.verify_button.isEnabled()
    assert any(
        label.isVisible() and "Карантин пуст" in label.text()
        for label in view.objects.findChildren(QLabel)
    )
    view.goto(2)
    assert not view.open_saved.isEnabled()
    assert any(
        label.isVisible() and "Отчётов пока нет" in label.text()
        for label in view.reports.findChildren(QLabel)
    )
