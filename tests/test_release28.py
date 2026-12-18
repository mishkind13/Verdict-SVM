"""Проверка таймера, предварительной выдачи и повторов без реальных образцов угроз."""

from dataclasses import asdict
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock
from zipfile import ZipFile

import pytest
import yara

from verdict import metrics, scan
from verdict.samples import demo_catalog
from verdict.storage import Storage, as_html
from verdict.ui import PREVIEW_LIMIT, LiveRows


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "0 с"),
        (0.01, "менее 0,1 с"),
        (0.1, "0,1 с"),
        (59.94, "59,9 с"),
        (59.99, "1 мин 00 с"),
        (60, "1 мин 00 с"),
        (61.2, "1 мин 01,2 с"),
        (3599.99, "1 ч 00 мин 00 с"),
        (3600, "1 ч 00 мин 00 с"),
        (7431.4, "2 ч 03 мин 51,4 с"),
        (90003, "25 ч 00 мин 03 с"),
    ],
)
def test_elapsed(seconds, text):
    assert metrics.elapsed_text(seconds) == text


def test_history(tmp_path):
    result = scan.Result(elapsed=7431.4)
    store = Storage(tmp_path / "store")
    try:
        report = store.prepare(demo_catalog(), "Учебный пример", ["fixture"], "start", result)
        assert "2 ч 03 мин 51,4 с" in as_html(report)
        assert report["result"]["elapsed"] == 7431.4
        assert metrics.duration(7431.4) == "2 ч 03 мин 51,4 с"
    finally:
        store.close()


def test_preview_is_bounded():
    live = LiveRows()
    r = scan.Result()
    r.publish = live.append
    for i in range(1200):
        r.add_hit(scan.Finding(str(i), "test", "Файл", "b" * 64, "YARA", "test", "test"))
    r.hits[-1].name = "changed"
    counts, rows = live.take()
    assert counts == (0, 0, 1200) and len(rows) == PREVIEW_LIMIT and rows[0][:2] == ("1199", "test")
    assert len(r.hits) == 1200 and live.take() is None
    assert "publish" not in asdict(r)


def test_lru(monkeypatch):
    monkeypatch.setattr(scan, "CACHE_ENTRIES", 2)
    cache = scan.MatchCache()
    cache.remember("A")
    cache.remember("B")
    assert cache.seen("A")
    cache.remember("C")
    assert not cache.seen("B") and cache.seen("C") and cache.seen("A")


def test_members(tmp_path):
    p = tmp_path / "test.zip"
    with ZipFile(p, "x") as archive:
        for i in range(10):
            archive.writestr(f"{i}.txt", b"normal")
        archive.writestr("review.txt.ps1", b"normal")
        for i in range(3):
            archive.writestr(f"match{i}", b"VERDICT-SVM-LAB-MARKER-02")
    s = scan.Scanner(demo_catalog())
    live = LiveRows()
    s.result.publish = live.append
    r = s.run([p])
    assert r.reused_members == 10 and r.checked == 15 and r.review_count == 1 and not r.skipped
    assert len([hit for hit in r.hits if hit.kind == "Вложение"]) == 3
    assert live.take()[0][-1] == len(r.hits) and not s.cache.keys
    assert "вложений 10" in " ".join(metrics.lines(asdict(r)))


def test_no_error_reuse(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "READERS", 1)
    db = demo_catalog()
    db.rules = Mock()
    db.rules.match.side_effect = [yara.TimeoutError(), [], [SimpleNamespace(rule="Other")]]
    a = tmp_path / "a.txt"
    a.write_bytes(b"ordinary")
    b = tmp_path / "b.txt"
    b.write_bytes(b"different")
    s = scan.Scanner(db)
    r = s.run([b, a, a, a])
    assert db.rules.match.call_count == 3 and r.checked == 3 and r.skipped == 1
    assert r.reused_files == 1 and r.hits[0].path == str(b) and not s.cache.keys
    s2 = scan.Scanner(demo_catalog())
    assert s2.run([a]).reused_files == 0


def test_buffer_and_header(tmp_path):
    s = scan.Scanner(demo_catalog())
    p = tmp_path / "neutral.txt"
    p.write_bytes(b"x" * 100_000)
    first = s.prepare(p)
    assert first[1] is None and len(first[2]) == 4096 and not first[-1]
    assert s.prepare(p)[-1]
    p.write_bytes(b"VERDICT-SVM-LAB-MARKER-02" + b"x" * 100_000)
    data = s.prepare(p)
    assert not data[-1] and sha256(data[1]).hexdigest() == data[3]
    assert not s.prepare(p)[-1]


def test_archive_progress(tmp_path, monkeypatch):
    p = tmp_path / "progress.zip"
    with ZipFile(p, "x") as z:
        z.writestr("nested.txt", b"ordinary content")
    sink = []
    monkeypatch.setattr(
        scan,
        "time",
        SimpleNamespace(monotonic=iter([10, 11]).__next__, perf_counter=scan.time.perf_counter),
    )
    scan.Scanner(demo_catalog(), progress=lambda *args: sink.append(args)).run([p])
    assert sink[-1][0] == 2 and sink[-1][-1].endswith("nested.txt")
