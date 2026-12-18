"""Проверка статических предупреждений, происхождения индикаторов и совместимости."""

import json
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

import pytest
from PySide6.QtWidgets import QApplication, QTabWidget

from tools.indicators import verified_list
from tools.media import review_exercise
from verdict import metrics, review
from verdict.catalog import Catalog
from verdict.report_view import ResultsDialog
from verdict.samples import demo_catalog
from verdict.scan import Result, Scanner
from verdict.storage import Storage, as_html


def test_pinned_input():
    key = sha256(b"neutral").hexdigest()
    data = f"Label {key}\n{key.upper()}\n{key}\n".encode()
    spec = {"sha256": sha256(data).hexdigest(), "count": 1}
    assert verified_list(data, spec) == [key]
    with pytest.raises(ValueError):
        verified_list(data + b" ", spec)
    with pytest.raises(ValueError):
        verified_list(data, dict(spec, count=2))


def test_catalog_expansion():
    base = Catalog(Path("assets"))
    pins = json.loads(Path("tools/data/feeds.json").read_text("utf8"))
    counts = [sum(v == label for v in base.sources.values()) for label in pins["lists"]]
    assert counts == [2319, 349, 128, 49, 32, 10, 5, 35]
    assert base.version == "SVM-06" and len(base.hashes) == 134597 and base.count == 3344
    assert len(set(base.hashes.values())) == 134597
    assert base.update(Path("assets/Update.vdb")).hashes == base.hashes


def test_pe_metadata_only():
    # Неполная структура в памяти. Нет секций, точки входа или выполняемого кода.
    stub = bytearray(256)
    stub[:2] = b"MZ"
    assert review.reason("text.txt", stub) is None
    stub[60:64] = (2**32 - 1).to_bytes(4, "little")
    assert not review.pe_header(stub)
    stub[60:64] = (64).to_bytes(4, "little")
    stub[64:68] = b"PE\0\0"
    assert not review.pe_header(stub)
    stub[70] = 1
    stub[84] = 96
    stub[88:90] = b"\x0b\x01"
    assert review.reason("text.TXT", stub) == "pe_data"
    assert review.reason("invoice.PdF.ExE", stub) == "double_pe"
    assert not review.reason("program.exe", stub)
    assert not review.reason("invoice.PdF.ExE", b"MZ")
    assert not review.pe_header(stub[:120])


def test_shortcut_and_scripts():
    header = review.SHORTCUT + bytes(56)
    assert review.reason("x.jpg.lnk", header) == "double_link"
    assert review.reason("x.jpg", header) == "link_data"
    assert not review.reason("x.jpg", header[:21])
    assert not review.reason("x.lnk", header)
    assert review.reason("nested/price.XLSX.Ps1", b"") == "double_script"
    assert not review.reason("nested.xlsx/price.ps1", b"")
    assert not review.reason("price.ps1.txt", b"")


def test_archive_has_separate_review(tmp_path):
    z = tmp_path / "Review.zip"
    review_exercise(z)
    s = Scanner(Catalog(Path("assets")))
    result = s.run([z], trace_files=True)
    assert result.checked == 3 and result.members_checked == 2
    assert not result.skipped and not result.hits
    assert result.review_count == 1 and result.review_kinds == {"double_script": 1}
    assert "review" not in result.file_checks[0]
    with ZipFile(z) as opened:
        digest = sha256(opened.read("Notes.txt.ps1")).hexdigest()
    assert result.reviews[0]["sha256"] == digest
    store = Storage(tmp_path / "events")
    try:
        report = store.finish(s.db, "Выборочная", [z], "test", result)
        assert store.valid() and store.recent()[0][-1] == "На проверку"
        assert store.review_totals(1, 0) == {report["id"]: 1}
        assert store.read(report["id"]) == report
        assert digest in as_html(report)
        assert json.loads(next(store.reports.glob("*.json")).read_text("utf8")) == report
        updated = {**report, "result": asdict(Result())}
        store.save(updated)
        assert not store.review_totals(1, 0)
    finally:
        store.close()
    app = QApplication.instance() or QApplication([])
    dlg = ResultsDialog(None, asdict(result))
    tabs = dlg.findChild(QTabWidget)
    assert tabs.tabText(1) == "На проверку · 1"
    page = tabs.widget(1)
    page.query.setText(digest)
    assert "Notes.txt.ps1" in page.text.toPlainText()
    page.query.setText("nonexistent")
    assert "Совпадений нет" in page.text.toPlainText()
    dlg.close()
    app.processEvents()


def test_explicit_and_exclusions(tmp_path):
    target = tmp_path / "Data.pdf.ps1"
    target.write_bytes(b"# text only")
    for args in ({"exclude": [target]}, {"hashes": [sha256(target.read_bytes()).hexdigest()]}):
        r = Scanner(demo_catalog(), **args).run([target], trace_files=True)
        assert not r.review_count and r.skipped == 1
    r = Scanner(demo_catalog()).run([target], trace_files=True)
    assert r.file_checks[0]["review"] == review.REASONS["double_script"]
    assert "На проверку" in " ".join(metrics.file_lines(asdict(r)))
    assert not r.hits and r.review_count == r.checked == 1


def test_retention_limits(monkeypatch):
    result = Result()
    monkeypatch.setattr(review, "MAX_ROWS", 2)
    for n in range(5):
        review.inspect(result, f"Sample{n}.txt.js", b"", "a" * 64)
    assert result.review_count == 5 and len(result.reviews) == 2
    assert "сохранено 2" in metrics.lines(asdict(result))[0]
    monkeypatch.setattr(review, "MAX_CHARS", 1)
    new = Result()
    review.inspect(new, "file.txt.ps1", b"", "b" * 64)
    assert not new.reviews and new.review_count == 1


def test_session_status(tmp_path):
    store = Storage(tmp_path / "events")
    try:
        for record, label in [
            (Result(skipped=1), "С ограничениями"),
            (Result(skipped=1, stopped=True), "Остановлено"),
            (Result(), "Успех"),
        ]:
            store.finish(demo_catalog(), "Опыт", ["test"], "test", record)
            assert store.recent()[0][-1] == label
        assert store.valid()
    finally:
        store.close()
