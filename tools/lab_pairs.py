"""Парные замеры на верифицированных файлах только внутри Verdict-Lab."""

import ctypes
import json
import os
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from copy import copy
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from tools.lab_control import digest, select_windows
from verdict import VERSION, decoder, scan
from verdict.catalog import Catalog
from verdict.storage import stamp


def measure(engine, db, entries, size):
    """Отдельно измерить ожидание до начала задания и вызовы YARA."""
    paths = [Path(row["path"]) for row in entries.values()]
    waits = []
    matches = []

    class Pool(ThreadPoolExecutor):
        """Сохранить момент начала выполнения функции для каждого пути."""

        def submit(self, fn, /, *args, **kwargs):
            """Учесть внутреннюю выдачу задачи и создание свободного потока."""
            tick = time.perf_counter()

            def timed():
                """Измерять до первой операции обработчика."""
                waits.append(time.perf_counter() - tick)
                return fn(*args, **kwargs)

            return super().submit(timed)

    class Rules:
        """Наблюдать только синхронные вызовы готового набора правил."""

        def match(self, **kwargs):
            """Учитывать время до возврата управления обёртке."""
            start = time.perf_counter()
            try:
                return db.rules.match(**kwargs)
            finally:
                matches.append(time.perf_counter() - start)

    local = copy(db)
    local.rules = Rules()
    with patch.object(engine, "ThreadPoolExecutor", Pool):
        start = time.perf_counter()
        result = engine.Scanner(local).run(paths)
        elapsed = time.perf_counter() - start
    if not (
        engine.READERS == 6
        and result.checked
        == result.files_hashed
        == result.yara_files
        == len(entries)
        == len(matches)
        == len(waits)
        and result.hashed_bytes == size
        and result.hash_seconds > 0
        and not (result.hits or result.skipped or result.stopped)
        and all(digest(Path(row["path"])) == key for key, row in entries.items())
    ):
        raise ValueError("Нарушена полнота проверки или изменён файл")
    return {
        "elapsed": elapsed,
        "rate": size / result.hash_seconds / 1e6,
        "yara": sum(matches),
        "queue": sum(waits),
        "queue_p95_ms": sorted(waits)[(95 * len(waits) - 1) // 100] * 1000,
        "yara_p95_ms": sorted(matches)[(95 * len(matches) - 1) // 100] * 1000,
        "hash": result.hash_seconds,
        "hash_workers": result.hash_worker_seconds,
        "checked": result.checked,
    }


def pairs(base, engines, entries):
    """После прогрева выполнить восемь пар с равным числом первых и вторых запусков."""
    if len(engines) != 2 or not entries:
        raise ValueError("Пустая выборка или неверное число ядер")
    size = sum(scan.local(Path(row["path"])).st_size for row in entries.values())
    token = sha256(
        json.dumps(entries, sort_keys=True, ensure_ascii=False, indent=2).encode()
    ).hexdigest()
    data = {
        "size": size,
        "count": len(entries),
        "sha256": token,
        "base": base.version,
        "trials": [],
    }
    labels = list(engines)
    for i in range(9):
        order = labels[::-1] if i in (2, 4, 6, 8) else labels
        data["trials"].append({key: measure(engines[key], base, entries, size) for key in order})
    return data


def format_result(data):
    """Показать медианы восьми проходов и все парные длительности."""
    rows = data["trials"][1:]
    left, right = rows[0]
    lines = [
        f"{data['count']} объектов · {data['size'] / 1e6:.2f} МБ · {data['base']} · 6 потоков",
        "SHA-256 перечня · " + data["sha256"][:24] + "…",
        "После прогрева · восемь пар с чередованием порядка",
        f"Время обхода в секундах · {left} / {right}",
        *(
            "     ".join(
                f"{i + 1}. {rows[i][left]['elapsed']:.3f} / {rows[i][right]['elapsed']:.3f}"
                for i in (j, j + 1)
            )
            for j in range(0, 8, 2)
        ),
        "",
        "Медианы восьми проходов",
    ]
    for key in (left, right):
        m = {k: statistics.median(r[key][k] for r in rows) for k in rows[0][key]}
        lines.extend(
            [
                f"{key} · обход {m['elapsed']:.3f} с · SHA-256 {m['rate']:.2f} МБ/с",
                f"Сумма по заданиям · YARA {m['yara']:.3f} с · ожидание {m['queue']:.3f} с",
                f"95-й процентиль · YARA {m['yara_p95_ms']:.2f} мс · ожидание {m['queue_p95_ms']:.2f} мс",
            ]
        )
    wins = sum(r[right]["elapsed"] < r[left]["elapsed"] for r in rows)
    return "\n".join(
        lines
        + [f"{right} быстрее в {wins} парах из 8", "18 проходов без изменений, тревог и пропусков."]
    )


def main():
    """Запуск только с испытательного оптического диска в гостевой учётной записи."""
    root = Path(sys.executable).parent
    if not (
        getattr(sys, "frozen", False)
        and os.name == "nt"
        and Path.home().name == "Lab"
        and ctypes.windll.kernel32.GetDriveTypeW(root.anchor) == 5
    ):
        return
    dialog = ctypes.windll.user32.MessageBoxW
    title = "Вердикт-СВМ · сравнение ядер на подписанных файлах"
    if (
        dialog(
            None,
            "Сравнить два ядра в восьми парах и сохранить числовой протокол в папке Контроль10?",
            title,
            4,
        )
        != 6
    ):
        return
    try:
        from ref07 import VERSION as old
        from ref07 import scan as previous

        base = Catalog(root)
        data = pairs(base, {old: previous, VERSION: scan}, select_windows()[0])
        folder = Path.home() / "Desktop" / "Контроль10"
        folder.mkdir(exist_ok=True)
        scan.local(folder)
        with (folder / ("Пары-" + stamp().replace(":", "-") + ".json")).open(
            "x", encoding="utf-8"
        ) as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        text = format_result(data)
    except Exception as exc:
        text = "Серия прервана · " + type(exc).__name__
    dialog(None, text, title, 0)


if __name__ == "__main__" and not decoder.internal():
    main()
