"""Парный опыт с ядрами 0.7.0 и 0.8.0. Только учебный DVD и подписанные файлы ВМ."""

import ctypes
import json
import os
import statistics
import sys
import time
from hashlib import sha256
from pathlib import Path

from tools.lab_control import digest, select_windows
from verdict import metrics, scan
from verdict.catalog import Catalog


def series(base):
    """Сравнить одинаковую выборку после прогрева и проверить полноту каждого прохода."""
    from ref07 import scan as previous

    entries, _ = select_windows()
    if not entries:
        raise ValueError("Нет выборки")
    token = sha256(
        json.dumps(entries, sort_keys=True, ensure_ascii=False, indent=2).encode("utf-8")
    ).hexdigest()
    paths = [Path(obj["path"]) for obj in entries.values()]
    size = sum(scan.local(p).st_size for p in paths)
    results = {"0.7.0": [], "0.8.0": []}
    lines = [
        f"{len(paths)} подписанных файлов · {size / 1e6:.2f} МБ · {base.version} · 6 потоков",
        "SHA-256 перечня · " + token[:24] + "…",
        "Один прогрев каждого ядра. Затем три пары замеров.",
        "",
    ]
    for index, key in enumerate(
        ["0.7.0", "0.8.0", "0.7.0", "0.8.0", "0.8.0", "0.7.0", "0.7.0", "0.8.0"]
    ):
        engine = previous if key == "0.7.0" else scan
        start = time.perf_counter()
        r = engine.Scanner(base).run(paths)
        elapsed = time.perf_counter() - start
        metrics.finish(r, 0)
        if not (
            engine.READERS == 6
            and r.checked == r.files_hashed == r.yara_files == len(paths)
            and all(digest(Path(item["path"])) == key for key, item in entries.items())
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
    lines.append("Все файлы прошли SHA-256 и YARA · 0 изменений, пропусков и тревог")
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
    title = "Вердикт-СВМ · парная проверка подписанных файлов"
    dialog = ctypes.windll.user32.MessageBoxW
    if (
        dialog(
            None,
            "Сравнить версии 0.7.0 и 0.8.0 на подписанных файлах Windows и приложений в ВМ?",
            title,
            4,
        )
        != 6
    ):
        return
    try:
        base = Catalog(root)
        result = series(base)
        dialog(None, result, title, 0)
    except Exception as exc:
        dialog(None, "Опыт не завершён · " + type(exc).__name__, title, 16)


if __name__ == "__main__":
    main()
