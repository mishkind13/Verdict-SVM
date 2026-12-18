"""Регрессии проверки пути, распределения времени и совместимости старых отчётов."""

import json
import stat
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import pytest
from PySide6.QtWidgets import QApplication, QTabWidget

from verdict import metrics, scan
from verdict.report_view import ResultsDialog
from verdict.samples import demo_catalog
from verdict.storage import Storage, as_html

KNOWN = b"VERDICT-SVM-CHECK-01"


@pytest.mark.parametrize(
    "flag", [stat.FILE_ATTRIBUTE_REPARSE_POINT, stat.FILE_ATTRIBUTE_OFFLINE, 0, 0xFFFFFFFF]
)
def test_parent_state_is_live(tmp_path, monkeypatch, flag):
    txt = tmp_path / "text.txt"
    txt.write_bytes(KNOWN)
    s = scan.Scanner(demo_catalog())
    original = scan._attributes

    def changed(p):
        return flag if Path(p) == tmp_path else original(p)

    assert s.prepare(txt)
    monkeypatch.setattr(scan, "_attributes", changed)
    with pytest.raises((ValueError, OSError)):
        s.prepare(txt)
    assert s.parent_names.cache_info().hits == 1
    r = s.run([txt])
    assert not r.checked and not r.hits and r.skipped == 1


@pytest.mark.parametrize("name", ["NUL", "lpt9.txt", "name.", "space ", "A:part", "AUX", ".."])
def test_bad_parent(tmp_path, name):
    with pytest.raises(ValueError):
        scan.local(tmp_path / name / "normal.txt")


def test_failed_drive_check(tmp_path, monkeypatch):
    s = scan.Scanner(demo_catalog())
    p = tmp_path / "sample"
    p.write_bytes(KNOWN)
    assert s.prepare(p)
    monkeypatch.setattr(scan, "_drive_type", lambda _: 4)
    r = s.run([p])
    assert not r.checked and r.skipped == 1 and "Сетевые" in r.errors[0][1]


def test_exclusion_matrix(tmp_path):
    p = tmp_path / "inner"
    p.mkdir()
    a, b, c, d = (p / "a", p / "b", tmp_path / "c", tmp_path / "d")
    for path in [a, b, c, d]:
        path.write_bytes(KNOWN)
    s = scan.Scanner(demo_catalog(), exclude=[p, c])
    r = s.run([a, b, c, d])
    assert r.checked == 1 and r.skipped == 3 and r.hits[0].path == str(d)
    assert not s.parent_names.cache_info().currsize
    assert not s.excluded_parent.cache_info().currsize


@pytest.mark.parametrize(
    "size,index",
    [(0, 0), (65536, 0), (65537, 1), (2**21, 1), (2**21 + 1, 2), (2**24, 2), (2**24 + 1, 3)],
)
def test_bands(size, index):
    assert scan.band(size) == index


def test_read_intervals():
    c = scan.ReadClock()
    with patch("verdict.scan.time.perf_counter", side_effect=[2, 3, 7, 9, 10, 12]):
        with c.measure(65536), c.measure(2**23):
            assert c.active == 2
        with pytest.raises(OSError), c.measure(2**26):
            raise OSError()
    assert c.total == 9 and c.worker_seconds == 13
    assert c.longest == 7
    assert [g["worker_seconds"] for g in c.groups] == [7, 0, 4, 2]
    assert [g["attempts"] for g in c.groups] == [1, 0, 1, 1]


@pytest.mark.parametrize("shift", [-3600, -5, 0, 4.99, 5, 3600])
def test_wall_clock_does_not_change_rate(shift):
    clock = metrics.ScanTiming()
    result = scan.Result(hash_seconds=2, hashed_bytes=100_000_000)
    with patch.object(metrics, "time") as fake:
        fake.perf_counter.side_effect = [100, 101, 102, 103]
        fake.time.side_effect = [500, 501 + shift, 503]
        assert clock.tick() == ""
        clock.begin()
        clock.tick()
        clock.progress()
        clock.finish(result)
        assert clock.tick() == ""
    metrics.finish(result, 0.1)
    assert result.elapsed == 3 and result.hash_mbps == 50
    assert result.timing["max_shift_seconds"] == abs(shift)
    assert result.timing["warning"] == (abs(shift) >= 5)
    assert result.timing["max_progress_seconds"] == 2
    assert result.timing["ui_gaps"] == 0


def test_long_worker_operation_with_live_interface():
    clock = metrics.ScanTiming()
    result = scan.Result()
    with patch.object(metrics, "time") as fake:
        fake.perf_counter.side_effect = [0, 1, 2, 3, 4, 5, 6, 6.1, 7]
        fake.time.side_effect = [0, 1, 2, 3, 4, 5, 6.1, 7]
        clock.begin()
        for _ in range(4):
            assert "Нет новых данных" not in clock.tick()
        assert "Нет новых данных" in clock.tick()
        clock.progress()
        assert "Нет новых данных" not in clock.tick()
        clock.finish(result)
    assert not result.timing["warning"]
    assert result.timing["max_progress_seconds"] == 6
    assert result.timing["max_ui_seconds"] == 1.1


def test_timer_gap_includes_trailing_wait():
    clock = metrics.ScanTiming()
    result = scan.Result(stopped=True)
    with patch.object(metrics, "time") as fake:
        fake.perf_counter.side_effect = [0, 3, 5, 10, 14410]
        fake.time.side_effect = [0, 5, 10, 14410]
        clock.begin()
        clock.progress()
        assert "задержка" in clock.tick()
        clock.tick()
        clock.finish(result)
    assert result.timing["ui_gaps"] == 3
    assert result.timing["max_progress_seconds"] == 14407
    assert result.timing["max_ui_seconds"] == 14400
    assert result.timing["warning"]
    assert result.elapsed == 14410
    assert "Повторите замер" in metrics.lines(asdict(result))[0]
    assert not list(metrics.timing_lines({}))


def test_speed_data(tmp_path):
    sizes = [65536, 65538, 2**21 + 2, 2**24 + 2]
    for i, n in enumerate(sizes):
        with (tmp_path / f"{i}.txt").open("xb") as f:
            f.truncate(n)
    r = scan.Scanner(demo_catalog()).run([tmp_path])
    metrics.finish(r, 0)
    assert r.reader_limit == 6 and r.yara_files == 4
    assert [g["bytes"] for g in r.read_groups] == sizes
    assert sum(g["files"] for g in r.read_groups) == r.files_hashed
    assert sum(g["worker_seconds"] for g in r.read_groups) == pytest.approx(
        r.hash_worker_seconds, abs=3e-6
    )
    store = Storage(tmp_path / "events")
    try:
        doc = store.finish(demo_catalog(), "Опыт", [tmp_path], "test", r)
        assert store.read(doc["id"]) == doc
        assert (
            json.loads(next(store.reports.glob("*.json")).read_text())["result"]["read_groups"]
            == r.read_groups
        )
        html = as_html(doc)
        for group in scan.BANDS:
            assert group in html
        assert "Доля времени" in html
    finally:
        store.close()
    app = QApplication.instance() or QApplication([])
    dlg = ResultsDialog(None, asdict(r))
    tabs = dlg.findChild(QTabWidget)
    assert tabs.count() == 4 and tabs.tabText(3) == "Скорость"
    dlg.close()
    app.processEvents()


def test_zero_duration():
    rows = list(metrics.profile({"read_groups": scan.ReadClock().groups}))
    assert len(rows) == 4 and all(r[-1] == "0.0 %" for r in rows)


def test_failed_attempt_does_not_inflate_volume(tmp_path, monkeypatch):
    file = tmp_path / "a.txt"
    file.write_bytes(KNOWN)
    with patch("verdict.scan.unchanged", side_effect=[False, True, True]):
        r = scan.Scanner(demo_catalog()).run([file])
    assert r.read_groups[0]["attempts"] == 2
    assert r.read_groups[0]["files"] == 1 and r.read_groups[0]["bytes"] == len(KNOWN)
    assert len(r.hits) == 1


def test_mixed_workload(tmp_path):
    targets = []
    for n in [2**21, 2**21 + 1, 2**22, 2**22 + 1]:
        p = tmp_path / f"data-{n}"
        with p.open("wb") as stream:
            stream.seek(n - 25)
            stream.write(b"VERDICT-SVM-LAB-MARKER-02")
        targets.append(p)
    r = scan.Scanner(demo_catalog()).run(targets)
    assert r.checked == r.files_hashed == r.yara_files == 4 and not r.skipped
    assert [h.path for h in r.hits] == list(map(str, reversed(targets)))
