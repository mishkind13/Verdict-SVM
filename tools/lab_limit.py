"""Опыт в гостевой Windows. Меняется только предел параллельного чтения файла."""

import ctypes
import os
import statistics
import sys
import time
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from verdict import metrics, scan
from verdict.catalog import Catalog

COUNT = 32
SIZE = 3 * 2**20


def series(folder, base):
    """Проверить оба порога на тех же текстах и сравнить медианы трёх проходов."""
    manifest = sha256()
    for i in range(COUNT):
        token = sha256(f"Limit08-{i}".encode()).hexdigest().encode()
        text = token * (SIZE // len(token))
        (folder / f"{i:02}.txt").write_bytes(text)
        manifest.update(sha256(text).digest())
    lines = [
        f"{COUNT} текста по 3 МиБ · {base.version} · {scan.READERS} потоков",
        f"SHA-256 перечня · {manifest.hexdigest()[:24]}…",
        "Порог     Время обхода     Чтение и SHA-256",
    ]
    values = {2: [], 4: []}
    initial = scan.PARALLEL_LIMIT
    try:
        for i, limit in enumerate((2, 4, 2, 4, 4, 2, 2, 4)):
            scan.PARALLEL_LIMIT = limit * 2**20
            start = time.perf_counter()
            r = scan.Scanner(base).run([folder])
            seconds = time.perf_counter() - start
            metrics.finish(r, 0)
            if not (
                r.checked == r.files_hashed == r.yara_files == COUNT
                and r.hashed_bytes == COUNT * SIZE
                and r.read_groups[2]["files"] == r.read_groups[2]["attempts"] == COUNT
                and not (r.hits or r.skipped or r.stopped)
            ):
                raise ValueError("Неполная проверка")
            if i >= 2:
                values[limit].append((seconds, r.hash_mbps))
                lines.append(
                    f"{limit} МиБ          {seconds:.3f} с             {r.hash_mbps:.2f} МБ/с"
                )
    finally:
        scan.PARALLEL_LIMIT = initial
    lines.append("Медианы после прогрева")
    for limit, pairs in values.items():
        seconds, rate = map(statistics.median, zip(*pairs, strict=True))
        lines.append(f"{limit} МиБ          {seconds:.3f} с             {rate:.2f} МБ/с")
    lines.extend(
        [
            f"Сумма пиков за весь опыт · {r.peak_bytes / 1e6:.1f} МБ",
            "Каждый проход · 32 SHA-256 и YARA · 0 пропусков и совпадений",
        ]
    )
    return "\n".join(lines)


def main():
    """Запуск только с DVD в гостевой учётной записи Lab."""
    root = Path(sys.executable).parent
    if (
        not getattr(sys, "frozen", False)
        or os.name != "nt"
        or Path.home().name != "Lab"
        or ctypes.windll.kernel32.GetDriveTypeW(root.anchor) != 5
    ):
        return
    title = "Вердикт-СВМ 0.8.0 · порог параллельного чтения"
    dialog = ctypes.windll.user32.MessageBoxW
    if dialog(None, "Создать 32 временных текста и сравнить пороги 2 и 4 МиБ?", title, 4) != 6:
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
