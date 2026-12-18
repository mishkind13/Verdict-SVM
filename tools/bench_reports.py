"""Парный опыт с искусственным отчётом без обхода файлов, Qt и вычисления сигнатур."""

import hashlib
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

import psutil

from verdict.scan import Finding, Result


def measure(storage, base):
    """Измерить один цикл в отдельном процессе. Входные данные не зависят от хоста."""
    process = psutil.Process()
    folder = Path(tempfile.mkdtemp(dir=base))
    store = storage.Storage(folder)
    try:
        count = 24576
        r = Result()
        r.checked = count + 3
        r.members_checked = count
        r.hits = [
            Finding(
                f"Archive-{i // 8192}.zip → " + ("Directory-12345/" * 13) + f"read-{i:05}.txt",
                "Test.Bench.14",
                "Вложение",
                "a" * 64,
                "SHA-256",
                "Нейтральный контрольный текст.",
            )
            for i in range(count)
        ]
        doc = {
            "id": "a" * 24,
            "host": "Lab",
            "os": "Windows",
            "base": "DEMO",
            "version": "bench",
            "mode": "Учебный пример",
            "targets": ["Trial"],
            "start": "2026-12-14",
            "end": "2026-12-14",
            "result": asdict(r),
        }
        del r
        before = process.memory_info().peak_wset
        start = time.perf_counter()
        store.save(doc)
        saved = time.perf_counter() - start
        peak = process.memory_info().peak_wset
        start = time.perf_counter()
        for _ in range(5):
            if hasattr(store, "summaries"):
                assert store.summaries()[0][4] == count
            else:
                for ident in store.history():
                    report = store.read(ident)
                    assert len(report["result"]["hits"]) == count
        history = time.perf_counter() - start
        files = {}
        for path in store.reports.iterdir():
            with path.open("rb") as f:
                files[path.suffix] = hashlib.file_digest(f, "sha256").hexdigest()
        assert set(files) == {".json", ".html"}
        return {
            "hits": count,
            "initial_bytes": before,
            "save_peak_bytes": peak,
            "save_seconds": round(saved, 5),
            "five_lists_seconds": round(history, 5),
            "files": files,
        }
    finally:
        store.close()
