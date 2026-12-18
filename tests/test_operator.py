"""Проверка действий в окне. Поля диалогов подменены, внешние вызовы запрещены."""

import secrets
import time
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QComboBox, QDialog, QFileDialog, QLineEdit

from verdict import analysis as ai
from verdict import system, vault
from verdict.catalog import Catalog
from verdict.samples import sectors
from verdict.scan import inspect_sector
from verdict.storage import Storage
from verdict.ui import Window


@pytest.fixture
def window(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    w = Window(Catalog(Path("assets")), Storage(tmp_path / "store"))
    w.setAttribute(Qt.WA_DontShowOnScreen)
    w.show()
    w.messages = []
    pw = secrets.token_hex(18)
    w.password = lambda: pw

    def confirm(text, question=False):
        w.messages.append(text)
        return True

    w.message = confirm

    def wait():
        end = time.monotonic() + 45
        while w.job and time.monotonic() < end:
            app.processEvents()
            time.sleep(0.01)
        assert not w.job
        assert w.state.text() != "Операция прервана", w.messages

    w.wait = wait

    def no_connection(*args, **kwargs):
        pytest.fail("Запрос без разрешения")

    monkeypatch.setattr(ai.http.client, "HTTPSConnection", no_connection)
    yield w
    w.close()


def choose(monkeypatch, file):
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a: (str(file.absolute()), ""))


def test_window_timer_during_blocked_scan(window, monkeypatch, tmp_path):
    from threading import Event

    from PySide6.QtTest import QTest

    from verdict.scan import Scanner

    started, release = Event(), Event()
    original = Scanner.run

    def blocked(scanner, *args, **kwargs):
        started.set()
        assert release.wait(10)
        return original(scanner, *args, **kwargs)

    w = window
    monkeypatch.setattr(Scanner, "run", blocked)
    target = tmp_path / "input.txt"
    target.write_bytes(b"test")
    w.choose([target])
    w.begin()
    try:
        assert started.wait(5)
        QTest.qWait(750)
        assert w.pulse.isActive() and "Прошло" in w.notice.text()
        w.start.click()
        assert "Остановка" in w.state.text() and not w.start.isEnabled()
    finally:
        release.set()
        w.wait()
    assert w.report["result"]["stopped"]
    assert not w.pulse.isActive() and w.timing is None
    assert "Без сообщений сканера" in next(w.store.reports.glob("*.html")).read_text("utf-8")
    w.begin()
    w.wait()
    assert w.report["result"]["checked"] == 1
    assert not w.report["result"]["stopped"]
    assert w.report["result"]["timing"]["ui_gaps"] == 0


def test_install_and_reject(window, monkeypatch, tmp_path):
    w = window
    choose(monkeypatch, Path("assets/Update.vdb"))
    w.update_db()
    installed = w.store.root / "active.vdb"
    db = installed.read_bytes()
    assert w.db.version == "SVM-06"
    wrong = tmp_path / "broken.vdb"
    wrong.write_bytes(db[:-1])
    choose(monkeypatch, wrong)
    w.update_db()
    assert installed.read_bytes() == db and "повреждён" in w.messages[-1]


def test_offline_image_flow(window, monkeypatch, tmp_path):
    w = window
    sectors(tmp_path)
    src = tmp_path / "Broken.img"
    original = src.read_bytes()
    choose(monkeypatch, src)
    w.pick_boot()
    w.begin()
    w.wait()
    assert w.image_btn.isVisible() and w.results.rowCount() == 1
    assert w.skips.shortcut().toString() == "F5"
    choose(monkeypatch, tmp_path / "Reference.img")
    w.admin = False
    w.image_btn.click()
    assert "администратора" in w.messages[-1] and not vault.entries(w.store)
    w.admin = True
    monkeypatch.setattr(vault, "require_admin", lambda: None)
    w.image_btn.click()
    w.wait()
    assert len(list(w.store.reports.glob("*.img"))) == 1 and src.read_bytes() == original
    assert vault.entries(w.store)[0]["image"] and not vault.baselines(w.store)


def test_focus_leaves_results(window):
    """Таблица только для чтения. Tab переводит фокус к карточке, стрелки сменяют строку."""
    from PySide6.QtTest import QTest

    w = window
    w.demo.click()
    w.wait()
    w.results.setFocus()
    QTest.keyClick(w.results, Qt.Key_Down)
    i = w.results.currentRow()
    assert i == 1
    QTest.keyClick(w.results, Qt.Key_Tab)
    assert w.focusWidget() == w.details_btn and w.results.currentRow() == i


def test_operator_decision(window):
    w = window
    w.demo.click()
    w.wait()
    idx = next(
        i
        for i, h in enumerate(w.report["result"]["hits"])
        if h["method"] == "SHA-256" and h["kind"] == "Файл"
    )
    w.results.selectRow(idx)
    p = Path(w.selected()["path"])
    data = p.read_bytes()
    w.details = lambda: None
    w.advice()
    w.wait()
    assert w.selected()["analysis"]["advice"] == "ВОССТАНОВИТЬ"
    assert p.exists()
    w.isolate.click()
    w.wait()
    assert not w.store.vault.exists() and list(w.store.demo_vault.glob("*.vqr"))
    assert not p.exists() and w.selected()["action"] == "В карантине"
    assert w.results.currentRow() == idx and not w.isolate.isEnabled()
    w.goto(1)
    assert w.containers[0]["analysis"]["advice"] == "ВОССТАНОВИТЬ"
    w.take(False)
    w.wait()
    assert p.read_bytes() == data and not w.containers
    assert w.results.currentRow() == idx and w.selected()["action"] == "Восстановлено"
    assert w.objects.currentRow() == -1


def test_backup_flow(window, monkeypatch):
    w = window
    w.admin = True
    monkeypatch.setattr(vault, "require_admin", lambda: None)

    def device(scanner, admin):
        key = "Диск 2 · MBR"
        scanner.records[key] = bytes(510) + b"\x55\xaa"
        inspect_sector(key, scanner.records[key], scanner.db, scanner.result, True)

    monkeypatch.setattr(system, "disk_records", device)
    w.system_mode(system.BOOT)
    w.begin()
    w.wait()
    w.image_btn.click()
    w.wait()
    assert not w.records and vault.baselines(w.store)
    w.goto(1)
    w.take(False)
    w.wait()
    assert list(w.store.reports.glob("Sector-*.img")) and w.containers


def test_settings_and_decline(window, monkeypatch):
    from PySide6.QtWidgets import QPushButton

    w = window
    monkeypatch.setattr(ai, "check_connection", lambda *_: (("GigaChat-2",), "OK"))

    def select(dialog):
        dialog.findChild(QComboBox).setCurrentText(ai.CLOUD)
        dialog.findChild(QLineEdit).setText(secrets.token_hex(16))
        next(
            b for b in dialog.findChildren(QPushButton) if b.text() == "Проверить подключение"
        ).click()
        return 1

    monkeypatch.setattr(QDialog, "exec", select)
    w.ai_settings()
    assert w.ai.mode == ai.CLOUD
    w.demo_run()
    w.wait()
    w.message = lambda *a: False
    local = w.selected()["analysis"].copy()
    assert local["cloud_pending"] and local["automatic"] and local["mode"] == ai.OFF
    w.advice()
    assert not w.job and w.selected()["analysis"] == local


def test_changed_or_extra_stream(window, tmp_path):
    w = window
    w.demo_run()
    w.wait()
    hit = next(h for h in w.report["result"]["hits"] if h["kind"] == "Файл")
    path = Path(hit["path"])
    extra = Path(str(path) + ":note")
    extra.write_bytes(b"synthetic")
    with pytest.raises(ValueError, match="потоки"):
        vault.isolate(w.store, w.report, hit, w.password(), w.db)
    assert path.exists() and extra.read_bytes() == b"synthetic" and not vault.entries(w.store)
    target = tmp_path / "hardlink.txt"
    target.hardlink_to(path)
    with pytest.raises(ValueError, match="жёстких"):
        vault.isolate(w.store, w.report, hit, w.password(), w.db)
    assert path.exists() and target.exists()


def test_no_unintended_second_operation(window):
    """После восстановления кнопка удаления не должна обратиться к следующему объекту."""
    w = window
    w.demo.click()
    w.wait()
    controls = [i for i, h in enumerate(w.report["result"]["hits"]) if h["kind"] == "Файл"]
    for i in controls:
        w.results.selectRow(i)
        w.isolate.click()
        w.wait()
        assert w.results.currentRow() == i
    w.goto(1)
    w.objects.selectRow(1)
    first = w.containers[0]["id"]
    w.take(False)
    w.wait()
    assert w.objects.currentRow() == -1
    w.take(True)
    assert w.job is None and [c["id"] for c in vault.entries(w.store)] == [first]


def test_admin_gate(window, monkeypatch):
    """Отклонение запроса резервирования до создания контейнера."""
    w = window
    monkeypatch.setattr(system, "elevated", lambda: False)
    with pytest.raises(ValueError, match="администратора"):
        vault.container_folder(w.store, {"kind": "Файл"})
    with pytest.raises(ValueError, match="администратора"):
        vault.container_folder(w.store, {"kind": vault.SECTOR, "demo": True})
    assert not w.store.vault.exists() and not w.store.configured


def test_read_only_vault_verification(window):
    """Проверка по паролю сохраняет объект в карантине даже при ошибке имитовставки."""
    w = window
    w.demo_run()
    w.wait()
    w.results.selectRow(
        next(i for i, h in enumerate(w.report["result"]["hits"]) if h["kind"] == "Файл")
    )
    path = Path(w.selected()["path"])
    w.put()
    w.wait()
    w.goto(1)
    w.objects.selectRow(0)
    uid = w.containers[0]["id"]
    file = w.store.demo_vault / (uid + ".vqr")
    before = file.read_bytes()
    w.verify_container()
    w.wait()
    assert "Целостность подтверждена" in w.messages[-1]
    assert not path.exists() and file.read_bytes() == before
    changed = bytearray(before)
    changed[-1] ^= 1
    file.write_bytes(changed)
    with pytest.raises(ValueError, match="Имитовставка"):
        vault.verify_entry(w.store, uid, w.password())
    assert not path.exists() and file.read_bytes() == changed and w.store.valid()


def test_sector_advice(window, tmp_path):
    w = window
    sectors(tmp_path)
    w.choose([tmp_path / "Broken.img"], "Образ сектора")
    w.begin()
    w.wait()
    assert w.analyze.isEnabled() and not w.isolate.isEnabled()
    w.details = lambda: None
    w.advice()
    w.wait()
    hit = w.selected()
    assert hit["indicator"] == "Boot.MBR" and hit["analysis"]["mode"] == ai.OFF
    assert "вручную" in hit["advice"]


@pytest.mark.parametrize(
    ("age", "warn", "prompt"),
    [(3, False, False), (4, True, False), (30, True, False), (31, True, True)],
)
def test_catalog_day(window, tmp_path, age, warn, prompt):
    """Проверить пороги при выборе файла и отказаться от работы со старой базой."""
    from datetime import date, timedelta

    w = window
    src = tmp_path / "example.txt"
    src.write_bytes(b"ordinary text")
    w.db.created = (date.today() - timedelta(days=age)).isoformat()
    w.choose([src])
    assert ("Обновите базу" in w.notice.text()) == warn
    questions = []
    w.message = lambda text, question=False: questions.append((text, question)) or False
    w.begin()
    w.wait()
    if prompt:
        assert questions == [("База старше 30 дней. Продолжить проверку?", True)]
        assert not w.store.history()
    else:
        assert not questions
        assert w.report["result"]["files_hashed"] == 1


def test_restricted_boot(window):
    """Отказ до обращения к устройству в режиме без повышения прав."""
    w = window
    w.admin = False
    w.choose([Path("sample")], system.BOOT)
    w.begin()
    assert "администратора" in w.messages[-1]
    assert not w.job and not w.store.history()


@pytest.mark.parametrize("size", [11, 12, 128, 129])
def test_password_limits(tmp_path, size):
    """Проверяются границы длины и отсутствие открытого пароля в хранилище."""
    store = Storage(tmp_path / "data")
    password = secrets.token_hex(65)[:size]
    try:
        if size in (12, 128):
            store.authenticate(password, create=True)
            store.authenticate(password)
            assert store.configured
        else:
            with pytest.raises(ValueError, match="12"):
                store.authenticate(password, create=True)
            assert not store.configured and store.recent()[0][-1] == "Ошибка"
        assert password not in repr(store.recent()) and store.valid()
    finally:
        store.close()
    assert password.encode() not in (store.root / "events.sqlite").read_bytes()


@pytest.mark.parametrize("ident", ["", None, "a" * 65, "report", "session/path"])
def test_invalid_session(tmp_path, ident):
    """Отчёт с неверным идентификатором не попадает ни в БД, ни на диск."""
    store = Storage(tmp_path / "data")
    try:
        with pytest.raises(ValueError, match="идентификатор"):
            store.save({"id": ident})
        assert not store.history() and not list(store.reports.iterdir())
    finally:
        store.close()


def test_operator_reconcile(window):
    from unittest.mock import patch

    from verdict import ledger

    w = window
    w.demo_run()
    w.wait()
    doc = w.report
    hit = next(h for h in doc["result"]["hits"] if h["kind"] == "Файл")
    with (
        patch.object(ledger, "complete", side_effect=InterruptedError),
        pytest.raises(InterruptedError),
    ):
        vault.isolate(w.store, doc, hit, w.password())
    w.recovery_state()
    w.goto(1)
    assert w.locked and w.warning.isVisible() and w.resolve.isVisible()
    assert not w.remove_button.isEnabled() and not w.restore_button.isEnabled()
    with (
        patch.object(w, "message", return_value=False),
        patch.object(w, "password", side_effect=AssertionError),
    ):
        w.resolve.click()
    assert not w.job and ledger.pending(w.store)
    w.resolve.click()
    w.wait()
    assert not w.locked and not w.resolve.isVisible() and not w.warning.isVisible()
    assert w.objects.rowCount() == 1 and w.objects.currentRow() == -1
    assert "подтверждён" in w.messages[-1]


def test_retry_exports(window):
    from unittest.mock import patch

    from verdict import storage

    w = window
    with patch.object(storage, "write_report", side_effect=OSError):
        w.demo_run()
        w.wait()
    w.goto(2)
    assert "Повторите экспорт" in w.notice.text()
    assert w.retry.isVisible() and w.outstanding == 1
    w.retry.click()
    w.wait()
    assert not w.outstanding and not w.retry.isVisible()
    assert "Повторите экспорт" not in w.notice.text()


def test_history_page_selection(window):
    from verdict.samples import demo_catalog
    from verdict.scan import Result
    from verdict.storage import stamp

    w = window
    w.goto(2)
    assert not w.open_saved.isEnabled() and not w.history_nav.isVisible()
    doc = w.store.prepare(demo_catalog(), "Тест", ["example"], stamp(), Result())
    with w.store.con:
        for i in range(203):
            doc["id"] = f"{i:04x}"
            doc["result"]["checked"] = i
            w.store.stage(doc)
        w.store.con.execute("DELETE FROM exports WHERE id!='0001'")
    w.recovery_state()
    w.goto(2)
    assert w.history_nav.isVisible() and not w.newer.isEnabled()
    assert w.reports.rowCount() == 100 and w.ids[0] == "00ca"
    w.older.click()
    assert w.ids[0] == "0066"
    w.history_number.setValue(3)
    assert w.history_index == 2 and not w.older.isEnabled()
    assert w.ids == ["0002", "0001", "0000"]
    assert w.reports.item(1, 5).text() == "Ждёт экспорта"
    w.reports.selectRow(1)
    w.open_saved.click()
    assert w.report["id"] == "0001" and w.report["result"]["checked"] == 1


def test_automatic_retry_cancel_and_resume(window, monkeypatch):
    from threading import Event

    from verdict.samples import demo_catalog
    from verdict.scan import Result
    from verdict.storage import stamp

    w = window
    started, release = Event(), Event()
    original = w.store.export
    with w.store.con:
        for _ in range(3):
            w.store.stage(w.store.prepare(demo_catalog(), "Опыт", ["test"], stamp(), Result()))

    def blocked(ident):
        started.set()
        assert release.wait(10)
        original(ident)

    monkeypatch.setattr(w.store, "export", blocked)
    w.recovery_state()
    w.goto(2)
    w.retry_reports(automatic=True)
    try:
        assert started.wait(5)
        assert w.exporting and w.retry.isEnabled() and not w.reports.isEnabled()
        w.retry.click()
        assert w.job.stop.is_set() and not w.retry.isEnabled()
    finally:
        release.set()
        w.wait()
    assert not w.messages and w.outstanding == 2 and w.retry.isEnabled()
    assert w.reports.isEnabled() and not w.exporting
    w.retry_reports(automatic=True)
    w.wait()
    assert not w.outstanding and "восстановлены" in w.history_note.text()
    assert len(list(w.store.reports.glob("*.json"))) == 3


def test_retry_session_without_rescan(window):
    """Отказ SQLite после завершения проверки и повтор при открытом окне."""
    import sqlite3
    from unittest.mock import patch

    w = window
    real = w.store.event

    def fail(what, ok=True, *, status=None):
        if "Завершена проверка" in what:
            raise sqlite3.OperationalError("disk is full")
        real(what, ok, status=status)

    with patch.object(w.store, "event", fail):
        w.demo_run()
        w.wait()
        assert w.unsaved and not w.store.history() and not w.demo.isEnabled()
        assert w.start.text() == "Повторить запись"
        assert not any("Совпадение" in row[2] for row in w.store.recent())
        ident = w.unsaved["id"]
        w.start.click()
        w.wait()
        assert w.unsaved["id"] == ident and not w.store.history()
        with patch.object(w, "message", return_value=False):
            assert not w.close()
    w.start.click()
    w.wait()
    assert w.unsaved is None and w.demo.isEnabled() and w.store.valid()
    assert w.store.history() == [ident] and w.results.rowCount() == 3
    assert len(list(w.store.lab.glob("Опыт-*"))) == 1
    assert sum("Совпадение" in row[2] for row in w.store.recent()) == 3


def test_block_scan_without_space(window, monkeypatch):
    from types import SimpleNamespace

    from verdict import storage

    w = window
    w.choose([w.store.lab])
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _: SimpleNamespace(free=0))
    w.begin()
    assert w.job is None and not w.store.history() and "места" in w.messages[-1]
    assert w.start.text() == "Начать проверку"


def test_multi_page_selection(window, tmp_path):
    from verdict.samples import demo_catalog, examples
    from verdict.scan import Scanner
    from verdict.ui import RESULT_PAGE

    w = window
    db = demo_catalog()
    src = examples(w.store.lab) / "Контроль.txt"
    result = Scanner(db).run([src])
    doc = w.store.prepare(db, "Учебный пример", [src], "start", result)
    hits = [
        dict(doc["result"]["hits"][0], path=str(tmp_path / f"{i}.txt"))
        for i in range(RESULT_PAGE * 2 + 3)
    ]
    doc["result"]["hits"] = hits
    w.store.commit_report(doc)
    w.display(doc)
    assert w.pager.isVisible() and w.results.rowCount() == RESULT_PAGE and not w.earlier.isEnabled()
    w.later.click()
    w.results.selectRow(11)
    assert w.selected() == hits[RESULT_PAGE + 11]
    w.changed(None)
    assert w.selected() == hits[RESULT_PAGE + 11]
    w.later.click()
    assert w.results.rowCount() == 3 and not w.later.isEnabled()
    w.results.selectRow(2)
    assert w.selected() == hits[-1]
    w.earlier.click()
    assert w.selected() == hits[RESULT_PAGE]
    w.results.setCurrentCell(-1, -1)
    assert w.selected() is None
    doc["result"]["hits"] = hits[:1]
    w.display(doc)
    assert w.pager.isHidden() and w.selected() == hits[0]


def test_commit_keeps_window_alive(window):
    import threading
    from unittest.mock import patch

    w = window
    writing = threading.Event()
    release = threading.Event()
    original = w.store.commit_report

    def blocked(doc):
        assert threading.current_thread() != threading.main_thread()
        writing.set()
        assert release.wait(10)
        original(doc)

    with patch.object(w.store, "commit_report", blocked):
        w.demo_run()
        until = time.monotonic() + 8
        try:
            while not writing.is_set() and time.monotonic() < until:
                QApplication.processEvents()
                time.sleep(0.01)
            assert writing.is_set() and w.job and not w.start.isEnabled()
            assert w.state.text() == "Запись отчёта…" and not w.demo.isEnabled()
            assert not w.close()
        finally:
            release.set()
            w.wait()
    assert w.report and not w.unsaved and w.start.isEnabled()
    with patch.object(w.store, "read", side_effect=AssertionError):
        w.goto(2)
        assert w.reports.rowCount() == 1 and w.reports.item(0, 3).text() == "3"


def test_same_package_and_log_failure(window, monkeypatch):
    choose(monkeypatch, Path("assets/Update.vdb"))
    monkeypatch.setattr(window.store, "try_log", lambda *a: False)
    window.update_db()
    assert "той же ревизии" in window.messages[-1]
    assert "в журнал" in window.messages[-1]
    assert (window.store.root / "active.vdb").read_bytes() == Path("assets/Update.vdb").read_bytes()


def test_no_space_for_package(window, monkeypatch):
    choose(monkeypatch, Path("assets/Update.vdb"))
    db = window.db

    def fail(*args):
        raise OSError()

    monkeypatch.setattr(db, "update", fail)
    window.update_db()
    assert window.db is db and "свободное место" in window.messages[-1]
    assert not (window.store.root / "active.vdb").exists()


def test_pilot_return_and_tamper(window, monkeypatch):
    from shutil import copyfile

    from tools.lab_reports import pilot

    w = window
    root = w.store.root
    for name in (
        "signatures.sqlite",
        "signatures.sqlite.sig",
        "rules.yar",
        "rules.yar.sig",
        "Update.vdb",
    ):
        copyfile(Path("assets") / name, root.parent / name)
    choose(monkeypatch, root.parent / "Update.vdb")
    w.update_db()
    w.demo_run()
    w.wait()
    w.results.selectRow(
        next(
            i
            for i, h in enumerate(w.report["result"]["hits"])
            if Path(h["path"]).name == "Контроль.txt"
        )
    )
    item = Path(w.selected()["path"])
    w.put()
    w.wait()
    assert not item.exists()
    w.goto(1)
    w.objects.selectRow(0)
    w.verify_container()
    w.wait()
    w.take(False)
    w.wait()
    w.store.close()
    assert "Контроль.txt восстановлен" in pilot(root)
    item.write_bytes(b"X" * item.stat().st_size)
    with pytest.raises(ValueError, match="Содержимое после возврата"):
        pilot(root)
    w.store = Storage(root)


def test_neural_window_roundtrip(window, monkeypatch):
    from verdict.storage import as_html

    w = window
    assert w.ai.mode == ai.BUILTIN
    w.demo_run()
    w.wait()
    w.details = lambda: None
    w.advice()
    w.wait()
    saved = w.store.read(w.report["id"])
    assert "условное совпадение" in as_html(saved)
    assert w.selected()["analysis"]["simulation"]

    def select(dialog):
        mode = dialog.findChild(QComboBox)
        assert [mode.itemText(i) for i in range(mode.count())] == [ai.BUILTIN, ai.CLOUD, ai.OFF]
        assert len(dialog.findChildren(QLineEdit)) == 1
        mode.setCurrentText(ai.OFF)
        return 1

    monkeypatch.setattr(QDialog, "exec", select)
    w.ai_settings()
    assert w.ai.mode == ai.OFF
    w.advice()
    w.wait()
    assert w.selected()["analysis"]["mode"] == ai.OFF
    current = w.store.read(w.report["id"])
    hits = current["result"]["hits"]
    assert current["result"]["auto_analysis"]["neural"] == 3
    assert hits[0]["analysis"]["mode"] == ai.OFF and not hits[0]["analysis"].get("simulation")
    assert hits[1:] == saved["result"]["hits"][1:]
    assert as_html(current).count("условное совпадение") == 2
    assert w.store.valid()


@pytest.mark.parametrize("stop", [True, False])
def test_live_before_completion(window, monkeypatch, stop):
    from threading import Event

    from PySide6.QtTest import QTest

    from verdict.scan import Result

    w = window
    original = Result.add_hit
    first, release = Event(), Event()

    def hold(result, hit):
        original(result, hit)
        first.set()
        assert release.wait(10)

    monkeypatch.setattr(Result, "add_hit", hold)
    w.demo_run()
    try:
        assert first.wait(5)
        QTest.qWait(640)
        assert w.job and w.results.rowCount() == 1 and w.report is None
        assert not w.empty.isVisible() and w.selected() is None
        assert not any(b.isEnabled() for b in (w.isolate, w.details_btn, w.analyze, w.skips))
        assert w.results.item(0, 3).text() == "Ожидает итога"
        assert "Совпадений 1" in w.stats.text()
        if stop:
            w.start.click()
    finally:
        release.set()
        w.wait()
    r = w.report["result"]
    assert r["stopped"] == stop and w.store.valid()
    assert w.results.rowCount() == len(r["hits"]) == (1 if stop else 3)
    assert w.results.item(0, 3).text() == "Без изменений"
    assert w.details_btn.isEnabled() and w.selected()
    r["elapsed"] = 7431.4
    w.display(w.report)
    assert "2 ч 03 мин 51,4 с" in w.info.text()
    w.new_scan()
    assert w.results.rowCount() == 0 and w.selected() is None


def test_connection_and_reuse(window, monkeypatch):
    from PySide6.QtWidgets import QPushButton

    secret = secrets.token_hex(16)
    checks = []

    def probe(key, log):
        checks.append(ai.reveal(key) == secret)
        return ("GigaChat-2",), "Подключение проверено."

    monkeypatch.setattr(ai, "check_connection", probe)

    def select(dialog):
        mode = dialog.findChild(QComboBox)
        mode.setCurrentText(ai.CLOUD)
        field = dialog.findChild(QLineEdit)
        assert not field.text()
        check = next(
            b for b in dialog.findChildren(QPushButton) if b.text() == "Проверить подключение"
        )
        if not checks:
            assert not check.isEnabled()
            field.setText(secret)
            check.click()
        else:
            assert check.isEnabled()
        return 1

    monkeypatch.setattr(QDialog, "exec", select)
    window.ai_settings()
    assert checks == [True] and "проверено" in window.ai_status.text()
    window.ai_settings()
    assert checks == [True] and ai.reveal(window.ai.key) == secret
    assert secret not in repr(window.ai) and secret not in window.ai_status.text()
