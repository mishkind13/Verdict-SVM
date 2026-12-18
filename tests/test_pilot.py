"""Сверка измерений задержки и публикации подписанного пакета."""

from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import pytest

from verdict import metrics
from verdict.catalog import Catalog
from verdict.scan import ReadClock, Result


@pytest.mark.parametrize("delay", [0.2, 4.999, 5, 5.1, 200])
def test_read_intervals(delay):
    clock = ReadClock()
    with patch("verdict.scan.time") as timer:
        timer.perf_counter.side_effect = [0, 1, 1 + delay, 2 + delay]
        with clock.measure(64), clock.measure(128):
            pass
    assert clock.slow == int(delay >= 5) + int(delay + 2 >= 5)
    assert clock.total == delay + 2
    assert clock.worker_seconds == pytest.approx(2 * delay + 2)


@pytest.mark.parametrize("shift", [14400, -14400, 0])
def test_multiple_gaps_with_live_window(shift):
    timing = metrics.ScanTiming()
    result = Result(slow_reads=3)
    with patch.object(metrics, "time") as timer:
        timing_counter = [0]
        timer.perf_counter.side_effect = lambda: timing_counter[0]
        timer.time.side_effect = lambda: timing_counter[0] + (shift if timing_counter[0] > 4 else 0)
        timing.begin()
        for i in range(1, 19):
            timing_counter[0] = i
            timing.tick()
            if i in (5, 12):
                timing.progress()
        timing.finish(result)
    assert result.timing["progress_gaps"] == 3
    assert result.timing["ui_gaps"] == 0
    assert result.timing["max_progress_seconds"] == 7
    assert result.timing["warning"] == bool(shift)
    assert result.elapsed == 18
    doc = asdict(result)
    assert "долгих чтений с SHA-256 — 3" in "\n".join(metrics.lines(doc))
    del doc["timing"]["progress_gaps"]
    del doc["slow_reads"]
    assert "долгих чтений" not in "\n".join(metrics.lines(doc))


@pytest.mark.parametrize("failure", ["fsync", "replace"])
def test_failed_package_cleanup(tmp_path, failure):
    catalog = Catalog(Path("assets"))
    target = tmp_path / "active.vdb"
    target.write_bytes(b"prior")
    with patch("verdict.catalog.os." + failure, side_effect=OSError), pytest.raises(OSError):
        catalog.update(Path("assets/Update.vdb"), target)
    assert list(tmp_path.iterdir()) == [target]
    assert target.read_bytes() == b"prior"
