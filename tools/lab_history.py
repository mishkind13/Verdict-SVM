"""Оконная проверка истории и прерывания экспорта только в учебной ВМ с 2 ГиБ."""

import ctypes
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median
from unittest.mock import patch
from uuid import UUID

from tools.lab_reports import require
from verdict import VERSION, metrics, storage
from verdict.samples import demo_catalog
from verdict.scan import Finding, Result, local

MACHINE = UUID("0232cca3-ea07-4f4f-b30e-4b1079cd0929")
COUNT = 10003
HITS = 24576


def permitted():
    """Проверить DVD, учётную запись и UUID стенда по таблице SMBIOS."""
    if not (
        os.name == "nt"
        and getattr(sys, "frozen", False)
        and Path.home() == Path("C:/Users/Lab")
        and ctypes.windll.kernel32.GetDriveTypeW(Path(sys.executable).anchor) == 5
    ):
        return False
    read = ctypes.windll.kernel32.GetSystemFirmwareTable
    raw = ctypes.create_string_buffer(1024 * 1024)
    size = read(0x52534D42, 0, raw, len(raw))
    return 0 < size <= len(raw) and any(
        x in raw.raw[:size] for x in (MACHINE.bytes, MACHINE.bytes_le)
    )


def message(text, flags=0):
    """Зафиксировать точку опыта на экране гостевой системы."""
    return ctypes.windll.user32.MessageBoxW(
        None, text, "Вердикт-СВМ " + VERSION + " · учебный стенд", flags
    )


def history(app, folder):
    """Сформировать изолированную базу без файлов экспорта и пройти каждую страницу окна."""
    from verdict.ui import HISTORY_PAGE, Window

    store = storage.Storage(folder)
    db = demo_catalog()
    end = datetime.now().astimezone()
    doc = store.prepare(db, "Учебный пример", ["Контроль"], storage.stamp(), Result())
    with store.con:
        for i in range(COUNT):
            t = (end - timedelta(seconds=COUNT - i)).isoformat(timespec="seconds")
            doc.update(id=f"{i:016x}", start=t, end=t)
            doc["result"]["checked"] = i + 1
            store.stage(doc)
        store.con.execute("DELETE FROM exports")
    window = Window(db, store)
    window.setWindowTitle("УЧЕБНЫЕ ДАННЫЕ · измерение истории")
    window.showMaximized()
    app.processEvents()
    with patch.object(store, "read", side_effect=AssertionError("Прочитан полный отчёт")):
        start = time.perf_counter()
        window.goto(2)
        app.processEvents()
        first = time.perf_counter() - start
        message(
            f"Синтетическая история · {COUNT} сеансов\nВ таблице {window.reports.rowCount()} строк.\nПервое открытие · {first * 1000:.1f} мс\n\nОК — пройти все страницы."
        )
        seen = []
        times = []
        for page in range((COUNT - 1) // HISTORY_PAGE + 1):
            start = time.perf_counter()
            window.history_number.setValue(page + 1)
            app.processEvents()
            if page:
                times.append((time.perf_counter() - start) * 1000)
            require(window.reports.rowCount() == len(window.ids) <= HISTORY_PAGE, "Число строк")
            for n, ident in enumerate(window.ids):
                require(
                    window.reports.item(n, 2).text() == str(int(ident, 16) + 1), "Смещение строки"
                )
            seen.extend(window.ids)
        require(seen == [f"{i:016x}" for i in reversed(range(COUNT))], "Порядок сеансов")
    peak = sum(p.memory_info().peak_wset for p in metrics.processes()) / 1e6
    message(
        f"Страниц · {len(times) + 1} · проверено строк {len(seen)}\nПропусков и дублей нет. Полные отчёты не читались.\nПереходов · {len(times)} · медиана {median(times):.1f} мс\nМаксимум {max(times):.1f} мс · пик процесса до {peak:.1f} МБ\n\nОК — открыть самую раннюю запись."
    )
    window.reports.selectRow(len(window.ids) - 1)
    window.open_saved.click()
    app.processEvents()
    require(window.report["id"] == "0" * 16 and window.report["result"]["checked"] == 1, "Выбор")
    window.close()


def interrupted(app, root):
    """Остановить только эту утилиту в середине фоновой записи синтетического HTML."""
    from verdict.ui import Window

    require(not root.exists(), "Нужна новая папка данных")
    root.mkdir(exist_ok=False)
    store = storage.Storage(root)
    db = demo_catalog()
    result = Result(checked=HITS)
    result.hits = [
        Finding(
            "Учебный архив → " + "Каталог/" * 22 + f"текст-{i:05}.txt",
            "Test.History.16",
            "Вложение",
            "a" * 64,
            "SHA-256",
            "Синтетическая строка стенда.",
        )
        for i in range(HITS)
    ]
    doc = store.prepare(db, "Учебный пример", ["Нагрузочный сеанс"], storage.stamp(), result)
    del result
    original = storage.html_parts

    def stop_at_half(report):
        """Прервать запись, когда поток уже принял половину карточек."""
        count = 0
        for part in original(report):
            yield part
            if part.startswith("<article><b>Test.History.16"):
                count += 1
                if count == HITS // 2:
                    message(
                        f"В SQLite записан один сеанс · {HITS} строк.\nJSON опубликован. В HTML передано {count} карточек.\n\nОК — аварийно завершить только стендовую утилиту.\nЗатем снова откройте History16 для сверки."
                    )
                    os._exit(47)

    w = Window(db, store)
    w.showMaximized()
    w.unsaved = doc
    with patch.object(storage, "html_parts", stop_at_half):
        w.persist_results()
        while w.job:
            app.processEvents()
            time.sleep(0.01)
    raise RuntimeError("Точка прерывания не достигнута")


def check(root):
    """Независимо проверить состояние до запуска основной программы, без изменения базы."""
    folder = root / "Отчёты"
    db = root / "events.sqlite"
    for p in [folder, db]:
        local(p)
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        require(con.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Структура")
        require(con.execute("SELECT COUNT(*) FROM scans").fetchone() == (1,), "Лишние сеансы")
        ident, hits = con.execute("SELECT id,hits FROM scan_summary").fetchone()
        require(
            hits == HITS and con.execute("SELECT id FROM exports").fetchall() == [(ident,)],
            "Очередь",
        )
        require({p.name for p in folder.iterdir()} == {ident + ".json"}, "Состав папки")
    message(
        f"После прерывания · SQLite в порядке\nОдин сеанс · {hits} строк · в очереди 1 задание\nJSON на диске · HTML отсутствует · временных файлов нет\n\nОткройте Verdict16 → Verdict.exe. После восстановления закройте программу и запустите Review16."
    )


def main():
    """Ограничить опыт отдельным каталогом новой версии на выделенном стенде."""
    if not permitted():
        return
    root = Path.home() / "Desktop" / "Verdict16" / "Данные"
    try:
        local(root.parent / "Verdict.exe")
        if root.exists():
            check(root)
            return
        if (
            message(
                "Проверить 10 003 учебных сеанса и остановку фоновой записи в новой папке Verdict16?",
                4,
            )
            != 6
        ):
            return
        from PySide6.QtWidgets import QApplication

        app = QApplication([])
        app.setQuitOnLastWindowClosed(False)
        with tempfile.TemporaryDirectory(prefix="History16-") as folder:
            history(app, Path(folder) / "Session")
        interrupted(app, root)
    except Exception as exc:
        message("Опыт не завершён · " + type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__":
    main()
