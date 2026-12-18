"""Только для стенда. Проверить обработку отказов при передаче безопасного 7z."""

import ctypes
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch

from verdict import VERSION, containers, decoder

CASE = "VERDICT_LAB_CASE"


def replacement(*args):
    """Заменить библиотечный вызов только внутри испытательного процесса."""
    mode = os.environ[CASE]
    if mode == "exit":
        os._exit(47)
    if mode == "memory":
        ctypes.create_string_buffer(decoder.MEMORY + 1)
        raise ValueError("Квота не сработала")
    if mode in {"wait", "stop"}:
        time.sleep(40)
    raise ValueError("Сбой испытания")


def helper():
    """Подменять функцию только в отдельном проверочном комплекте."""
    if os.environ.get(CASE) in {"wait", "stop", "exit", "memory"}:
        with patch.object(containers, "native", replacement):
            return decoder.internal()
    return decoder.internal()


def run_case(archive, after, mode):
    """После отказа проверить следующий учебный текст и отсутствие зависших процессов."""
    import psutil

    from verdict.samples import demo_catalog
    from verdict.scan import Scanner

    before = {p.pid for p in psutil.Process().children()}
    start = time.monotonic()
    scan = Scanner(demo_catalog(), cancel=lambda: mode == "stop" and time.monotonic() - start > 1)
    with (
        patch.dict(os.environ, {CASE: mode}),
        patch.object(scan, "accept", wraps=scan.accept) as accept,
    ):
        # Сканер забирает пути с конца списка. Сверяем фактический порядок обработки.
        r = scan.run([after, archive])
        order = [item.args[0] for item in accept.call_args_list]
    if order != ([archive] if mode == "stop" else [archive, after]):
        raise ValueError("Нарушен порядок проверки")
    duration = time.monotonic() - start
    active = {p.pid for p in psutil.Process().children()} - before
    if active or scan.guard.active or r.decoder_runs != 1:
        raise ValueError("Проверить процессы декодера")
    if mode == "stop":
        ok = r.stopped and not r.skipped and not r.hits and duration < 4
    else:
        messages = {"exit": decoder.ABORT, "memory": decoder.NO_MEMORY, "wait": decoder.TIMEOUT}
        ok = r.checked == 2 and len(r.hits) == 1 and r.hits[0].path == str(after)
        ok = ok and r.skipped == 1 and r.errors[0][1] == messages[mode]
        ok = ok and r.decoder_timeouts == int(mode == "wait") and not r.stopped
    if not ok:
        raise ValueError(f"{mode} · {r.limit_counts}")
    return round(duration, 2)


def main():
    """Оконная серия с испытательного DVD в учётной записи виртуальной машины."""
    from tempfile import TemporaryDirectory

    from verdict.samples import demo_catalog
    from verdict.scan import Scanner

    root = Path(sys.executable).parent
    if (
        not getattr(sys, "frozen", False)
        or Path.home().name != "Lab"
        or ctypes.windll.kernel32.GetDriveTypeW(root.anchor) != 5
    ):
        return
    dialog = ctypes.windll.user32.MessageBoxW
    title = "Вердикт-СВМ " + VERSION + " · отказы декодера"
    if (
        dialog(
            None,
            "Проверить квоту памяти, тайм-аут, аварийный выход и отмену на учебном архиве?",
            title,
            4,
        )
        != 6
    ):
        return
    try:
        labels = {
            "memory": "Запрос 192 МиБ + 1 байт отклонён",
            "exit": "Аварийный выход учтён",
            "wait": "Ожидание ограничено",
            "stop": "Проверка отменена",
        }
        rows = []
        with TemporaryDirectory() as temp:
            after = Path(temp) / "after.txt"
            after.write_bytes(b"VERDICT-SVM-CHECK-01")
            archive = root / "Text.7z"
            for mode, label in labels.items():
                rows.append(f"{label} · {run_case(archive, after, mode):.2f} с")
            r = Scanner(demo_catalog()).run([archive])
            if not (r.members_checked == 4 and len(r.hits) == 1 and not r.skipped):
                raise ValueError("Повторная проверка не прошла")
        rows += [
            "",
            "После трёх отказов следующий текст найден во всех случаях.",
            "При отмене пропусков и ложных совпадений нет.",
            "После каждого опыта дочерних процессов не осталось.",
            "Повторно прочитано 4 вложения, учебный текст найден.",
        ]
        dialog(None, "\n".join(rows), title, 0)
    except Exception as exc:
        dialog(None, str(exc), title, 16)


if __name__ == "__main__" and not helper():
    main()
