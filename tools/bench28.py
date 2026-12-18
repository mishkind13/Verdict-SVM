"""Сравнение модулей сканера на воспроизводимых нейтральных данных в отдельном процессе."""

import json
import time
from hashlib import sha256, shake_128
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from verdict import VERSION, metrics
from verdict.catalog import Catalog
from verdict.scan import Scanner


def payload(i, size):
    """Построить строку заданной длины из печатных символов."""
    return shake_128(str(i).encode()).hexdigest(size // 2).encode()


def fixtures(root, mixed):
    """В смешанном наборе каждая последовательность содержимого повторяется трижды."""
    files = []
    for i in range(48):
        path = root / f"{i:04d}.txt"
        path.write_bytes(payload(i % 16 if mixed else i, 2 * 1024**2))
        files.append(path)
    path = root / "items.zip"
    with ZipFile(path, "x") as archive:
        for i in range(768):
            archive.writestr(
                ZipInfo(f"{i:04d}.txt"),
                payload(1000 + (i % 256 if mixed else i), 16384),
                compress_type=ZIP_DEFLATED,
                compresslevel=1,
            )
    files.append(path)
    return files


def measure(db, mixed):
    """Исключить изготовление набора из времени. Проверять счётчики и контрольные суммы."""
    with TemporaryDirectory(dir=".work") as name:
        files = fixtures(Path(name), mixed)
        fingerprint = sha256(b"".join(sha256(f.read_bytes()).digest() for f in files)).hexdigest()
        scanner = Scanner(db)
        with metrics.observe_memory(scanner.guard):
            started = time.perf_counter()
            result = scanner.run(files)
            seconds = time.perf_counter() - started
        metrics.finish(result, 0)
        if (
            result.checked,
            result.skipped,
            len(result.hits),
            result.files_hashed,
            result.yara_files,
            result.members_checked,
        ) != (817, 0, 0, 49, 49, 768):
            raise ValueError("Различия контрольного набора")
        return {
            "version": VERSION,
            "case": "mixed" if mixed else "unique",
            "sha256": fingerprint,
            "seconds": round(seconds, 5),
            "peak_bytes": result.peak_bytes,
            "sampled_peak": result.sampled_peak,
            "checked": result.checked,
            "skipped": result.skipped,
            "hits": len(result.hits),
            "reused_files": getattr(result, "reused_files", 0),
            "reused_members": getattr(result, "reused_members", 0),
        }


def retained(db):
    """Измерить только байты в шести готовых результатах чтения без накладных расходов."""
    scanner = Scanner(db)
    with TemporaryDirectory(dir=".work") as folder:
        batch = []
        for i in range(6):
            f = Path(folder) / f"item-{i}.txt"
            f.write_bytes(payload(524 + i, 4 * 1024**2))
            batch.append(scanner.prepare(f))
        if not all(row[4] is None and not row[5] for row in batch):
            raise ValueError("Неожиданный результат")
        return {
            "version": VERSION,
            "readers": len(batch),
            "payload": sum(len(r[1] or b"") for r in batch),
            "prefix": sum(len(r[2]) for r in batch),
        }


if __name__ == "__main__":
    import sys

    catalog = Catalog(Path("assets"))
    print(
        json.dumps(
            retained(catalog)
            if sys.argv[1] == "queue"
            else measure(catalog, sys.argv[1] == "mixed")
        )
    )
