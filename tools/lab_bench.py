"""Оконная утилита сравнительного опыта. Только синтетические данные в гостевой Windows."""

import ctypes
import os
import statistics
import sys
import tempfile
import time
from hashlib import sha256
from pathlib import Path

from verdict import VERSION, metrics, scan
from verdict.catalog import Catalog

N = 1200
TITLE = f"Вердикт-СВМ {VERSION} · контрольный набор"


def corpus(folder):
    """Сформировать 300 групп файлов размером 1, 8, 64 и 256 КиБ."""
    total = 0
    manifest = sha256()
    for i in range(N):
        seed = sha256(f"Verdict-Lab-{i}".encode()).hexdigest().encode()
        data = seed * ((1, 8, 64, 256)[i % 4] * 16)
        total += len(data)
        manifest.update(sha256(data).digest())
        (folder / f"{i:04}.txt").write_bytes(data)
    return total, manifest.hexdigest()


def measure(base, folder, count, size):
    """Менять только число рабочих потоков и проверять, что обработан весь набор."""
    old = scan.READERS
    try:
        scan.READERS = count
        start = time.perf_counter()
        r = scan.Scanner(base).run([folder])
        elapsed = time.perf_counter() - start
        metrics.finish(r, 0)
        if (
            r.files_hashed != N
            or r.yara_files != N
            or r.checked != N
            or r.stopped
            or r.skipped
            or r.hashed_bytes != size
            or r.hits
        ):
            raise ValueError("Контрольные счётчики не совпали")
        return r.hash_mbps, elapsed
    finally:
        scan.READERS = old


def series(folder, base):
    """Выполнить разогрев и по три замера с одинаковой выборкой."""
    size, digest = corpus(folder)
    lines = [
        f"База {base.version} · {N} текстов · {size / 1e6:.2f} МБ",
        "SHA-256 перечня · " + digest[:24] + "…",
        "Прогрев 1 и 6 потоков, затем три парных опыта.",
        "Потоки      Чтение и SHA-256      Полный обход",
    ]
    series_data = {1: [], 6: []}
    for count in (1, 6):
        measure(base, folder, count, size)
    for count in (1, 6, 6, 1, 1, 6):
        speed, elapsed = measure(base, folder, count, size)
        series_data[count].append((speed, elapsed))
        lines.append(
            f"     {count}                 {speed:.2f} МБ/с                   {elapsed:.3f} с"
        )
    lines.append("Медианы")
    for count, values in series_data.items():
        speed, duration = map(statistics.median, zip(*values, strict=True))
        lines.append(
            f"     {count}                 {speed:.2f} МБ/с                   {duration:.3f} с"
        )
    lines.append("Каждый раз 1200 SHA-256 и 1200 YARA · 0 пропусков · 0 совпадений")
    return "\n".join(lines)


def main():
    """Не принимать пути, не читать системные каталоги и не запускать содержимое файлов."""
    if not getattr(sys, "frozen", False) or os.name != "nt":
        raise RuntimeError("Требуется отдельная оконная сборка для ВМ")
    dialog = ctypes.windll.user32.MessageBoxW
    if (
        dialog(
            None, "Создать временный набор в гостевой Windows и сравнить 1 и 6 потоков?", TITLE, 4
        )
        != 6
    ):
        return
    try:
        base = Catalog(Path(sys.executable).parent)
        with tempfile.TemporaryDirectory() as work:
            result = series(Path(work), base)
        dialog(None, result, TITLE, 0)
    except Exception as exc:
        dialog(None, "Серия не завершена · " + type(exc).__name__, TITLE, 16)


if __name__ == "__main__":
    main()
