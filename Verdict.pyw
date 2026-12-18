"""Графическая точка входа для Windows."""

import sys
from pathlib import Path

from verdict.decoder import internal


def main():
    """Проверить экземпляр и подписи, открыть базу событий и главное окно."""
    if internal():
        return 0
    from PySide6.QtCore import QLockFile
    from PySide6.QtWidgets import QApplication, QMessageBox

    from verdict import metrics
    from verdict.catalog import Catalog
    from verdict.storage import Storage
    from verdict.style import dark_palette
    from verdict.ui import Window

    app = QApplication(["Вердикт-СВМ"])
    app.setStyle("Fusion")
    dark_palette(app)
    frozen = getattr(sys, "frozen", False)
    root = Path(sys.executable if frozen else __file__).resolve().parent
    lock = QLockFile(str(root / "Verdict.lock"))
    if not lock.tryLock(0):
        QMessageBox.warning(
            None,
            "Вердикт-СВМ",
            "Программа уже открыта или папка недоступна для записи. Скопируйте весь комплект в отдельную локальную папку.",
        )
        return 1
    try:
        store = Storage(root / "Данные", retry_on_open=False)
    except Exception:
        QMessageBox.critical(
            None,
            "Вердикт-СВМ",
            "Не удалось открыть хранилище. Проверьте свободное место, права на запись и целостность журнала.",
        )
        return 1
    try:
        db = Catalog(root if frozen else root / "assets", frozen)
    except Exception:
        store.log("Ошибка проверки подписи программы или базы", False)
        store.close()
        QMessageBox.critical(
            None,
            "Вердикт-СВМ",
            "Не удалось проверить целостность программы и базы. Используйте полный исходный комплект.",
        )
        return 1
    update = store.root / "active.vdb"
    blocked = False
    try:
        db = db.installed(update)
    except Exception:
        blocked = True
        store.try_log("Установленное обновление не прошло проверку. Сканирование заблокировано.")
    win = Window(db, store, blocked=blocked)

    def problem(cls, value, tb):
        """Зарегистрировать класс ошибки и показать сообщение без технических подробностей."""
        store.try_log("Сбой интерфейса · " + cls.__name__)
        QMessageBox.warning(
            win,
            "Вердикт-СВМ",
            "Не удалось завершить операцию. Проверьте свободное место и доступ к каталогу программы.",
        )

    sys.excepthook = problem
    win.show()
    win.startup_seconds = metrics.ready()
    if win.outstanding and not win.locked:
        win.retry_reports(automatic=True)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
