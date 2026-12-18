"""Проверки 0.6 на синтетических текстах без обращений к устройствам и сети."""

import io
import json
import random
import struct
import zipfile
from dataclasses import asdict
from zlib import crc32

import brotli
import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QTabWidget

from tools.media import damaged_exercise
from verdict import metrics
from verdict.report_view import DetailPage, ResultsDialog
from verdict.samples import demo_catalog
from verdict.scan import Result, Scanner
from verdict.storage import Storage, as_html
from verdict.zipcodecs import CUSTOM, MAX_DICT, decode, lzma_reader

TEST = b"VERDICT-SVM-CHECK-01"


def packed(text, *, wrong=None):
    """Сформировать из текста корректную одиночную запись ZIP с кодом 34."""
    payload = brotli.compress(text, quality=5)
    if wrong == "truncated":
        payload = payload[:-1]
    if wrong == "junk":
        payload += b"extra"
    if wrong == "unknown":
        payload = b"not a compressed stream"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("note.txt", payload)
    data = bytearray(buf.getvalue())
    cd = data.rindex(b"PK\x01\x02")
    size = len(text) + {"larger": 1, "smaller": -1}.get(wrong, 0)
    checksum = crc32(text) ^ int(wrong == "crc")
    for pos in (8, cd + 10):
        struct.pack_into("<H", data, pos, CUSTOM)
        struct.pack_into("<III", data, pos + 6, checksum, len(payload), size)
    if wrong == "local":
        struct.pack_into("<H", data, 8, zipfile.ZIP_DEFLATED)
    if wrong == "encrypted":
        struct.pack_into("<H", data, 6, 1)
        struct.pack_into("<H", data, cd + 8, 1)
    return bytes(data)


def test_brotli_hit(tmp_path):
    """Подтвердить поиск по хешу распакованного объекта, включая тип и путь."""
    file = tmp_path / "example.archive"
    file.write_bytes(packed(TEST))
    r = Scanner(demo_catalog()).run([file])
    assert (r.archives_seen, r.members_checked, r.skipped, r.checked) == (1, 1, 0, 2)
    assert r.member_methods == {"Brotli (34)": 1}
    assert [h.method for h in r.hits] == ["SHA-256"]
    assert r.hits[0].path.endswith(" → note.txt")
    assert [file] == list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "data",
    [
        bytes(330000),
        random.Random(42).randbytes(73000) + bytes(180000),
        random.Random(64).randbytes(360000),
        b"",
        TEST,
    ],
)
def test_brotli_tail(data):
    """Дочитать буфер и сверить результат независимо от границ порций."""
    payload = brotli.compress(data, quality=5)
    actual = b"".join(decode(memoryview(payload), CUSTOM, len(data), lambda: False))
    assert data == actual


@pytest.mark.parametrize(
    "defect", ["unknown", "local", "truncated", "junk", "crc", "larger", "smaller", "encrypted"]
)
def test_unverified_34(tmp_path, defect):
    """Неподтверждённое декодирование не засчитывается в число проверенных вложений."""
    p = tmp_path / "test.zip"
    p.write_bytes(packed(TEST, wrong=defect))
    r = Scanner(demo_catalog()).run([p])
    assert not r.hits and not r.member_methods and r.members_checked == 0
    assert (r.checked, r.members_skipped, r.skipped) == (1, 1, 1)
    assert list(r.archive_issues) == [str(p)]
    assert r.errors[0][0].endswith("note.txt")


@pytest.mark.parametrize("prop,dictionary", [(225, 4096), (8, 4096), (93, MAX_DICT + 1), (93, 0)])
def test_bad_properties(prop, dictionary):
    """Недопустимый словарь либо биты кодирования отклоняются до создания декодера."""
    data = struct.pack("<BBHBI", 9, 4, 5, prop, dictionary) + b"data"
    with pytest.raises(ValueError):
        lzma_reader(data)


@pytest.mark.parametrize("n", [5000, 135000, 280000])
def test_zip_lzma(tmp_path, n):
    """SHA-256, контроль CRC и YARA для LZMA на произвольной границе порций."""
    p = tmp_path / "multi.zip"
    with zipfile.ZipFile(p, "x", zipfile.ZIP_LZMA) as z:
        z.writestr("control.txt", TEST)
        z.writestr("text.txt", random.Random(3).randbytes(n) + b"VERDICT-SVM-LAB-MARKER-02")
    r = Scanner(demo_catalog()).run([p])
    assert r.member_methods == {"LZMA": 2} and not r.skipped
    assert [h.method for h in r.hits if h.kind == "Вложение"] == ["SHA-256", "YARA"]


def test_bad_crc_followed_by_normal(tmp_path):
    """Неверный CRC и обработка последней записи, как на DVD выпуска."""
    p = tmp_path / "damaged.zip"
    damaged_exercise(p)
    r = Scanner(demo_catalog()).run([p])
    assert r.members_skipped == 1 and r.members_checked == 2
    assert r.archive_issues[str(p)]["issues"] == 1
    assert "damaged.txt" in r.errors[0][0] and "CRC32" in r.errors[0][1]


def test_nested_grouping(tmp_path):
    """Имя архива с символом стрелки сохраняется без разбора строки пути."""
    p = tmp_path / "outer → 1.zip"
    with zipfile.ZipFile(p, "x", zipfile.ZIP_DEFLATED) as z:
        z.writestr("inside.zip", packed(TEST, wrong="local"))
    r = Scanner(demo_catalog()).run([p])
    assert r.archives_seen == 2 and r.members_checked == 1
    assert list(r.archive_issues) == [str(p) + " → inside.zip"]
    assert r.skipped == 1


def test_old_report_view():
    """Возможен просмотр истории до появления новых полей."""
    app = QApplication.instance() or QApplication([])
    box = ResultsDialog(None, {"errors": [["obj", "reason"]], "skipped": 1, "details": []})
    box.setAttribute(Qt.WA_DontShowOnScreen)
    box.show()
    app.processEvents()
    assert box.findChild(QTabWidget).count() == 3
    box.close()


def test_detail_search():
    """Проверить листание, поиск без учёта регистра и совместный фильтр причин."""
    app = QApplication.instance() or QApplication([])
    rows = [(f"Directory/{i}.txt", "Ограничение" if i % 2 else "Ошибка") for i in range(120)]
    page = DetailPage(rows, True)
    page.setAttribute(Qt.WA_DontShowOnScreen)
    page.show()
    app.processEvents()
    assert page.next.isEnabled() and not page.back.isEnabled()
    page.next.click()
    assert page.page == 1 and page.text.toPlainText().startswith("Directory/50.txt")
    page.next.click()
    assert not page.next.isEnabled()
    page.back.click()
    page.query.setText("/112.TXT")
    assert page.filtered == [rows[112]] and page.page == 0
    page.reason.setCurrentText("Ограничение")
    assert not page.filtered
    page.query.clear()
    assert len(page.filtered) == 60 and "неполный" in page.status.text()
    page.close()


def test_group_report(tmp_path):
    """Сопоставить SQLite, HTML и JSON. Убедиться в экранировании имён."""
    r = Result(archives_seen=1)
    for i in range(3100):
        r.archive_skip("<x>.zip", "<warn>", f"folder/{i}.txt")
    assert len(r.errors) == 3100 and r.archive_issues["<x>.zip"]["members"] == 3100
    assert "3100" in " ".join(metrics.lines(asdict(r)))
    store = Storage(tmp_path / "events")
    try:
        report = store.finish(demo_catalog(), "Контроль", [tmp_path], "test", r)
        assert store.read(report["id"]) == report
        assert "<x>" not in as_html(report) and "&lt;x&gt;" in as_html(report)
        assert "folder/3099.txt" in as_html(report)
        assert json.loads(next(store.reports.glob("*.json")).read_text()) == report
    finally:
        store.close()


def test_limits_summary():
    """Подробные списки ограничены независимо от числовых итогов."""
    r = Result()
    for i in range(22000):
        r.archive_skip(f"{i}.zip", "Ошибка", "member")
    assert r.archive_overflow and len(r.archive_issues) == 2000 and len(r.errors) == 20000
    assert r.members_skipped == r.limit_counts["Ошибка"] == r.skipped == 22000
    r = Result()
    for i in range(150):
        r.archive_skip(str(i) + "a" * 40000, "Ошибка")
    assert len(r.errors) < 150 and r.skipped == 150 and r.archive_overflow
