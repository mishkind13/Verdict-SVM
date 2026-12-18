"""Опыт на учебных данных с замедлением открытия и сдвигом показаний внутри процесса ВМ."""

import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.lab_history import message, permitted
from tools.lab_reports import require
from verdict import metrics
from verdict.samples import demo_catalog
from verdict.storage import Storage


def series(window, app, files, durations, shift, cancel):
    """Имитировать ожидание только для трёх новых файлов стенда."""
    original = Path.open
    observed = []
    start = time.perf_counter()
    offset = 0

    def delayed(item, *args, **kwargs):
        """Сохранить штатную обработку объекта после задержки на открытии."""
        if item in files and args == ("rb",):
            observed.append(item)
            time.sleep(durations[len(observed) - 1])
        return original(item, *args, **kwargs)

    def wall():
        """Изменять только отсчёт для ScanTiming, без изменения часов ОС."""
        return time.time() + offset

    simulated = SimpleNamespace(perf_counter=time.perf_counter, time=wall)
    window.choose(files)
    with patch.object(Path, "open", delayed), patch.object(metrics, "time", simulated):
        window.begin()
        stop_sent = False
        while window.job:
            app.processEvents()
            elapsed = time.perf_counter() - start
            if elapsed > 2:
                offset = shift
            if cancel and len(observed) == 2 and not stop_sent:
                window.start.click()
                stop_sent = True
            if elapsed > 90:
                raise TimeoutError("Не завершилась операция")
            time.sleep(0.02)

    r = window.report["result"]
    t = r["timing"]
    require(r["stopped"] == cancel and r["checked"] == (1 if cancel else 3), "Итоги обхода")
    require(r["slow_reads"] == sum(d >= 5 for d in durations), "Чтение")
    require(t["progress_gaps"] == r["slow_reads"], "Интервалы")
    require(
        abs(t["max_shift_seconds"] - abs(shift)) < 1 and t["warning"] == bool(shift),
        "Сдвиг времени",
    )
    require(not t["ui_gaps"] and not r["skipped"] and not r["hits"], "Доступность окна")
    require(window.store.read(window.report["id"]) == window.report, "Сохранение")
    return (
        f"Проверено {r['checked']} · {r['elapsed']:.2f} с · остановка {'да' if cancel else 'нет'}\n"
        f"Долгих чтений {r['slow_reads']} · пауз сканера {t['progress_gaps']} · максимум окна {t['max_ui_seconds']:.2f} с\n"
        f"Модуль расхождения часов {t['max_shift_seconds']:.2f} с"
    )


def main():
    """Выполнять опыт только в выделенной ВМ с DVD под Lab."""
    if (
        not permitted()
        or message(
            "Выполнить серию задержек в отдельной временной папке? Системные часы не изменятся.", 4
        )
        != 6
    ):
        return
    from PySide6.QtWidgets import QApplication

    from verdict.ui import Window

    app = QApplication([])
    app.setQuitOnLastWindowClosed(False)
    try:
        with tempfile.TemporaryDirectory(prefix="Delay17-") as folder:
            base = Path(folder)
            files = [base / f"sample{i}.txt" for i in range(3)]
            text = b"0123456789ABCDEF" * (5 * 65536)
            for item in files:
                item.write_bytes(text)
            window = Window(demo_catalog(), Storage(base / "Session"))
            window.showMaximized()
            app.processEvents()
            outcomes = []
            for durations, shift, cancel in [
                ([5.4, 6, 6.6], 14400, False),
                ([0, 5.4], -14400, True),
                ([0, 0, 0], 0, False),
            ]:
                outcomes.append(series(window, app, files, durations, shift, cancel))
            require(all(item.read_bytes() == text for item in files), "Содержимое файлов")
            require(not window.store.retry_exports(), "Остались задания")
            window.close()
            message("Три файла по 5 МиБ · исходные байты совпали\n\n" + "\n\n".join(outcomes))
    except Exception as exc:
        message(type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__":
    main()
