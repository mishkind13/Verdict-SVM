"""Нагрузка на отчёты, историю и декодер только в учебном клоне с 2 ГиБ."""

import hashlib
import tempfile
import time
from collections import Counter
from pathlib import Path
from unittest.mock import patch
from uuid import UUID
from zipfile import ZIP_DEFLATED, ZipFile

from tools import lab_outage as lab
from tools.lab_reports import require
from verdict import decoder, metrics
from verdict.samples import demo_catalog
from verdict.scan import MAX_ENTRIES, Scanner
from verdict.storage import Storage

N = MAX_ENTRIES * 3


def samples(root):
    """Три разных архива с длинными именами и двумя сигнатурами внутри."""
    texts = (b"VERDICT-SVM-CHECK-01", b"hello VERDICT-SVM-LAB-MARKER-02 end")
    paths = []
    for group in range(3):
        file = root / f"Control-{group}.zip"
        with ZipFile(file, "x", compression=ZIP_DEFLATED) as z:
            for i in range(MAX_ENTRIES):
                z.writestr(
                    f"Series-{group}/" + ("Directory-12345/" * 10) + f"read-{i:04}.txt",
                    texts[i % 2],
                )
        paths.append(file)
    return paths


def digest(path):
    """Прочитать файл порциями."""
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def archive(path):
    """Проверить длинную непрерывную цепочку, остановить второй проход между двумя текстами."""
    db = demo_catalog()
    before = time.perf_counter()
    first = Scanner(db).run([path])
    total = time.perf_counter() - before
    require(
        first.members_checked == len(first.hits) == 1024
        and not first.skipped
        and first.decoder_runs == 1
        and not first.decoder_timeouts,
        f"RAR · {first.members_checked} · {first.errors[:1]}",
    )
    before = time.perf_counter()
    sc = Scanner(db, lambda: sc.result.members_checked >= 137)
    r = sc.run([path])
    stopped = time.perf_counter() - before
    require(
        r.stopped
        and not r.skipped
        and r.members_checked == len(r.hits) == 137
        and r.decoder_runs == 1
        and not r.decoder_timeouts,
        "Остановка RAR",
    )
    lab.message(
        f"Непрерывный RAR3 · 1024 текста\nПервый проход · 1024 из 1024 · {total:.3f} с\nВторой проход · остановка после 137 записей · {stopped:.3f} с\nОграничений и превышений времени нет.\n\nОК — начать проверку трёх ZIP."
    )


def exercise(root):
    """Вызвать обычный путь проверки в окне. Не подменять код подготовки и записи отчёта."""
    from PySide6.QtWidgets import QApplication

    from verdict.ui import Window

    app = QApplication([])
    s = Storage(root / "Session")
    db = demo_catalog()
    files = samples(root)
    w = Window(db, s)
    w.showMaximized()
    w.choose(files, "Учебный пример")
    app.processEvents()
    start = time.perf_counter()
    w.begin()
    ticks = 0
    while w.job:
        app.processEvents()
        if w.unsaved:
            ticks += 1
        time.sleep(0.01)
    elapsed = time.perf_counter() - start
    require(not w.unsaved and w.report is not None, "Сохранение")
    doc = w.report
    r = doc["result"]
    require(
        r["checked"] == N + 3
        and r["members_checked"] == N
        and len(r["hits"]) == N
        and not r["skipped"],
        f"Сеанс · {r['checked']} · {len(r['hits'])} · {r['errors'][:1]}",
    )
    require(
        Counter(h["method"] for h in r["hits"]) == {"SHA-256": N // 2, "YARA": N // 2}, "Методы"
    )
    require(min(len(h["path"]) for h in r["hits"]) > 240 and ticks, "Длина путей или работа окна")

    def peak():
        """Учитывать пики рабочих наборов процесса и загрузчика."""
        return sum(p.memory_info().peak_wset for p in metrics.processes()) / 1e6

    w.show_hits(N)
    w.results.selectRow(w.results.rowCount() - 1)
    require(w.selected() == r["hits"][-1], "Последняя строка")
    app.processEvents()
    after = peak()
    lab.message(
        f"Три ZIP · {N} из {N} · без пропусков\nПо SHA-256 и YARA · по {N // 2} совпадений\nПроверка с записью · {elapsed:.2f} с · циклов окна при записи {ticks}\nПик при проверке · {r['peak_bytes'] / 1e6:.2f} МБ\nС записью и показом · {after:.2f} МБ\n\nОК — повторить экспорт, проверить историю."
    )
    start = time.perf_counter()
    with patch.object(s, "read", side_effect=AssertionError):
        for _ in range(20):
            w.goto(2)
            app.processEvents()
            require(w.reports.item(0, 3).text() == str(N), "Сводка")
    history = time.perf_counter() - start
    brief = peak()
    outputs = [s.reports / (doc["id"] + ext) for ext in (".html", ".json")]
    hashes = list(map(digest, outputs))
    with s.con:
        s.con.execute("INSERT INTO exports VALUES(?)", (doc["id"],))
    w.recovery_state()
    start = time.perf_counter()
    with patch.object(w, "message") as dialog:
        w.retry_reports()
        while w.job:
            app.processEvents()
            time.sleep(0.01)
        dialog.assert_called_once_with("Файлы отчётов обновлены.")
    duration = time.perf_counter() - start
    require(
        hashes == list(map(digest, outputs))
        and s.valid()
        and not w.outstanding
        and s.con.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
        "Повтор экспорта",
    )
    w.open_report()
    app.processEvents()
    require(len(w.report["result"]["hits"]) == N, "Открытие из истории")
    count = s.con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    last = peak()
    lab.message(
        f"Загрузка списка 20 раз · {history:.3f} с · пик {brief:.2f} МБ\nЧтений полных отчётов при открытии списка нет.\nПовторный экспорт · {duration:.2f} с · HTML и JSON побайтово совпали.\nСеанс из истории · все {N} строк доступны.\nSQLite и журнал согласованы · событий {count}\nПик с повтором и открытием · {last:.2f} МБ\nСуммарный размер отчётов · {sum(p.stat().st_size for p in outputs) / 1e6:.2f} МБ"
    )
    w.close()


def main():
    """Выполнять нагрузку исключительно в выделенной ВМ."""
    import sys

    lab.MACHINE = UUID("0232cca3-ea07-4f4f-b30e-4b1079cd0929")
    if not lab.on_clone():
        return
    if lab.message("Проверить RAR3 и три архива по 8192 учебных текста на клоне?", 4) != 6:
        return
    try:
        archive(Path(sys.executable).parent / "Chain1024.rar")
        exercise(Path(tempfile.mkdtemp(prefix="Trial14-")))
    except Exception as exc:
        lab.message(type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__" and not decoder.internal():
    main()
