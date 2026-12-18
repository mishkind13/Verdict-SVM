"""Испытание предельного числа вложений в отдельном клоне с 2 ГиБ ОЗУ."""

import tempfile
from pathlib import Path
from uuid import UUID
from zipfile import ZipFile

from tools import lab_outage as lab
from tools.lab_reports import require, review
from verdict import decoder, metrics
from verdict.samples import demo_catalog
from verdict.scan import MAX_ENTRIES, Scanner
from verdict.storage import Storage, stamp


def exercise(root):
    """Сверить полный отчёт, навигацию и пики рабочих наборов вместе с загрузчиком."""
    from PySide6.QtWidgets import QApplication

    from verdict.ui import RESULT_PAGE, Window

    app = QApplication([])
    db = demo_catalog()
    source = root / "Control.zip"
    with ZipFile(source, "x") as archive:
        for i in range(MAX_ENTRIES):
            archive.writestr(f"Group/entry-{i:04}.txt", b"VERDICT-SVM-CHECK-01")
    s = Storage(root / "Session")
    w = Window(db, s)
    w.showMaximized()
    app.processEvents()
    start = stamp()
    r = Scanner(db).run([source])
    metrics.finish(r, 0)
    require(
        r.checked == MAX_ENTRIES + 1 and len(r.hits) == MAX_ENTRIES and not r.skipped,
        "Сканирование",
    )
    peak = r.peak_bytes
    doc = s.finish(db, "Учебный пример", [source], start, r)
    w.display(doc)
    for i in range(0, MAX_ENTRIES, RESULT_PAGE):
        if i:
            w.later.click()
        app.processEvents()
        require(w.selected()["path"].endswith(f"entry-{i:04}.txt"), "Неверное начало страницы")
        n = min(RESULT_PAGE, MAX_ENTRIES - i)
        require(w.results.rowCount() == n, "Размер страницы")
        w.results.selectRow(n - 1)
        require(
            w.selected()["path"].endswith(f"entry-{i + n - 1:04}.txt"), "Неверный конец страницы"
        )
    require(not w.later.isEnabled() and not w.isolate.isEnabled(), "Последняя страница")
    metrics.finish(r, 0)
    total = r.peak_bytes
    lab.message(
        f"Учебный ZIP · {MAX_ENTRIES} из {MAX_ENTRIES} совпадений\nПроверены первая и последняя строки каждой страницы.\nПик при проверке · {peak / 2**20:.2f} МиБ\nС записью отчёта и показом страниц · {total / 2**20:.2f} МиБ\n\nОК — закрыть окно и сверить SQLite, HTML и JSON."
    )
    w.close()
    result = review(s.root)
    require(0 < peak <= total <= 512_000_000, "Память вне допуска")
    lab.message(result + f"\nПик с учётом показа · {total / 2**20:.2f} МиБ")


def main():
    """Выполнять только в испытательной Windows с известным аппаратным UUID."""
    lab.MACHINE = UUID("f954a4f0-6b59-4cbc-a2b5-a87687c238c1")
    if not lab.on_clone():
        return
    if lab.message("Создать и проверить ZIP с 8192 нейтральными текстами?", 4) != 6:
        return
    try:
        exercise(Path(tempfile.mkdtemp(prefix="TrialStress13-")))
    except Exception as exc:
        lab.message(type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__" and not decoder.internal():
    main()
