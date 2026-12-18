"""Парный опыт с ядрами 0.7.0 и 0.8.0. Только учебный DVD и временные файлы ВМ."""

import ctypes
import os
import statistics
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.lab_bench import N, corpus
from verdict import metrics, scan
from verdict.catalog import Catalog


def series(folder, base):
    """Сравнить одинаковую выборку после прогрева и проверить полноту каждого прохода."""
    from ref07 import scan as previous

    deep = folder / "Local" / "Examples" / "Sample" / "Documents" / "Temporary" / "Files"
    deep.mkdir(parents=True)
    size, digest = corpus(deep)
    excluded = [folder / f"private{i}" for i in range(4)]
    results = {"0.7.0": [], "0.8.0": []}
    lines = [
        f"{N} текстов · {size / 1e6:.2f} МБ · {base.version} · 6 потоков",
        "SHA-256 перечня · " + digest[:24] + "…",
        "Один прогрев каждого ядра. Затем три пары замеров.",
        "",
    ]
    for index, key in enumerate(
        ["0.7.0", "0.8.0", "0.7.0", "0.8.0", "0.8.0", "0.7.0", "0.7.0", "0.8.0"]
    ):
        engine = previous if key == "0.7.0" else scan
        start = time.perf_counter()
        r = engine.Scanner(base, exclude=excluded).run([folder])
        elapsed = time.perf_counter() - start
        metrics.finish(r, 0)
        if not (
            engine.READERS == 6
            and r.checked == r.files_hashed == r.yara_files == N
            and r.hashed_bytes == size
            and not (r.hits or r.skipped or r.stopped)
        ):
            raise ValueError("Неполный проход")
        if index >= 2:
            results[key].append((elapsed, r.hash_mbps))
            lines.append(
                f"{key}    обход {elapsed:.3f} с    чтение и SHA-256 {r.hash_mbps:.2f} МБ/с"
            )
    lines.extend(["", "Медианы трёх измерений"])
    for key, pairs in results.items():
        seconds, rate = map(statistics.median, zip(*pairs, strict=True))
        lines.append(f"{key}    обход {seconds:.3f} с    чтение и SHA-256 {rate:.2f} МБ/с")
    lines.append("Каждый проход · 1 200 SHA-256 и YARA · 0 пропусков и совпадений")
    return "\n".join(lines)


def main():
    """Запуск только с DVD в учётной записи Lab."""
    root = Path(sys.executable).parent
    if (
        not getattr(sys, "frozen", False)
        or os.name != "nt"
        or Path.home().name != "Lab"
        or ctypes.windll.kernel32.GetDriveTypeW(root.anchor) != 5
    ):
        return
    title = "Вердикт-СВМ · сравнение двух выпусков"
    dialog = ctypes.windll.user32.MessageBoxW
    if (
        dialog(None, "Создать 1 200 временных текстов и сравнить версии 0.7.0 и 0.8.0?", title, 4)
        != 6
    ):
        return
    try:
        base = Catalog(root)
        with TemporaryDirectory() as work:
            result = series(Path(work), base)
        dialog(None, result, title, 0)
    except Exception as exc:
        dialog(None, "Опыт не завершён · " + type(exc).__name__, title, 16)


if __name__ == "__main__":
    main()
