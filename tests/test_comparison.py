"""Проверка границ наблюдения, счётчиков и выдачи по выбранным файлам."""

from dataclasses import asdict
from hashlib import sha256
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
from PySide6.QtWidgets import QApplication, QTabWidget

from verdict import metrics, scan
from verdict.report_view import ResultsDialog
from verdict.samples import demo_catalog
from verdict.storage import Storage, as_html


def test_trace(tmp_path):
    files = [tmp_path / f"{n}&x.txt" for n in range(5)]
    for p, content in zip(
        files,
        [b"neutral", b"VERDICT-SVM-CHECK-01", b"VERDICT-SVM-LAB-MARKER-02", b"exclude"],
        strict=False,
    ):
        p.write_bytes(content)
    s = scan.Scanner(demo_catalog(), hashes=[sha256(b"exclude").hexdigest()])
    r = s.run(files, trace_files=True)
    assert r.checked == 3 and r.skipped == 2 and len(r.hits) == 2
    checks = r.file_checks
    assert [row["path"] for row in checks] == list(map(str, files))
    for p, row in zip(files[:4], checks, strict=False):
        assert sha256(p.read_bytes()).hexdigest() == row["sha256"]
        assert row["size"] == p.stat().st_size
    for row, text in zip(
        checks,
        ["совпадений нет", "Совпадение по SHA-256", "совпадение YARA", "Исключено", "недоступен"],
        strict=False,
    ):
        assert text in row["status"]
    assert checks[-1]["sha256"] == ""
    store = Storage(tmp_path / "events")
    try:
        doc = store.finish(demo_catalog(), "Выборочная", files, "test", r)
        assert store.read(doc["id"]) == doc
        html = as_html(doc)
        assert "Завершено с ограничениями" in html and "Выбранные файлы" in html
        assert "0&amp;x.txt" in html and "0&x.txt" not in html
        assert checks[0]["sha256"] in html
        assert any("ограничений 2" in e[2] for e in store.recent())
    finally:
        store.close()
    app = QApplication.instance() or QApplication([])
    dlg = ResultsDialog(None, asdict(r))
    tabs = dlg.findChild(QTabWidget)
    assert tabs.tabText(1) == "Файлы"
    assert checks[0]["sha256"] in tabs.widget(1).toPlainText()
    dlg.close()
    app.processEvents()


def test_trace_bounds(tmp_path):
    files = [tmp_path / str(i) for i in range(34)]
    for path in files:
        path.write_bytes(b"ok")
    s = scan.Scanner(demo_catalog())
    r = s.run(files, trace_files=True)
    assert len(r.file_checks) == 32 and r.trace_omitted == 2 and r.checked == 34
    assert "первые 32" in list(metrics.file_lines(asdict(r)))[-1]
    assert not scan.Scanner(demo_catalog()).run([tmp_path], trace_files=True).file_checks
    assert not scan.Scanner(demo_catalog()).run(files).file_checks
    stopped = scan.Scanner(demo_catalog(), cancel=lambda: True).run(files, trace_files=True)
    assert metrics.outcome(asdict(stopped)) == "Остановлено"
    assert all(row["status"] == "Нет результата" for row in stopped.file_checks)


def test_trace_partial(tmp_path, monkeypatch):
    file = tmp_path / "large"
    file.write_bytes(b"neutral")
    monkeypatch.setattr(scan, "YARA_LIMIT", 2)
    result = scan.Scanner(demo_catalog()).run([file], trace_files=True)
    assert result.hash_only == 1 and "Только SHA-256" in result.file_checks[0]["status"]


def test_method22(tmp_path):
    file = tmp_path / "two.zip"
    with ZipFile(file, "w") as archive:
        archive.writestr("a", b"unknown")
        archive.writestr("b", b"plain text")
    content = bytearray(file.read_bytes())
    content[8] = 22
    content[content.index(b"PK\x01\x02") + 10] = 22
    file.write_bytes(content)
    r = scan.Scanner(demo_catalog()).run([file], trace_files=True)
    assert r.checked == 2 and r.members_checked == 1 and r.members_skipped == 1
    assert len(r.file_checks) == 1 and "22" in r.errors[0][1]


def test_simultaneous(monkeypatch):
    s = scan.Scanner(demo_catalog())
    settings = SimpleNamespace(rss=100)
    monkeypatch.setattr(
        metrics, "processes", lambda: [SimpleNamespace(memory_info=lambda: settings)]
    )
    monkeypatch.setattr(s.guard, "working_set", lambda: 30)
    with pytest.raises(ValueError), metrics.observe_memory(s.guard):
        settings.rss = 150
        s.guard.observe()
        settings.rss = 20
        raise ValueError()
    assert s.guard.observe is None
    r = s.result
    assert r.memory_samples >= 3 and r.sampled_peak == 180 and not r.memory_errors
    assert "краткие пики" in " ".join(metrics.lines(asdict(r)))


def test_incomplete_measurement(monkeypatch):
    s = scan.Scanner(demo_catalog())

    def error():
        raise OSError()

    monkeypatch.setattr(s.guard, "working_set", error)
    with metrics.observe_memory(s.guard):
        pass
    assert s.result.memory_errors >= 2 and not s.result.sampled_peak
