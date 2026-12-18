"""Проверка изоляции и отказов на искусственных записях."""

import os
import time
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import pytest
import win32api

from tools import lab_fault
from tools.lab_containers import KNOWN, codec_samples, seven
from verdict import decoder as d
from verdict import metrics, scan
from verdict.samples import demo_catalog


def lab_command():
    app, _, env = original()
    env["PYTHONPATH"] = str(Path.cwd())
    return app, f'"{app}" -m tools.lab_fault', env


original = d.command


@pytest.mark.parametrize("mode", ["memory", "exit", "wait", "stop"])
def test_worker_failure(mode, tmp_path, monkeypatch):
    file = tmp_path / "ordinary.7z"
    file.write_bytes(seven())
    after = tmp_path / "after.txt"
    after.write_bytes(KNOWN)
    monkeypatch.setattr(d, "command", lab_command)
    monkeypatch.setattr(d, "SECONDS", 2)
    duration = lab_fault.run_case(file, after, mode)
    if mode == "wait":
        assert 1.9 <= duration < 6
    assert set(tmp_path.iterdir()) == {file, after}


def test_shared_deadline_per_outer_archive(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "TOTAL_SECONDS", 0)
    p = tmp_path / "seven.7z"
    p.write_bytes(seven())
    r = scan.Scanner(demo_catalog()).run([p])
    assert not r.decoder_runs and r.skipped == 1 and "общий лимит" in r.errors[0][1]


def test_cancel_before_first_response():
    guard = d.Guard(scan.Result())
    with pytest.raises(d.Cancelled):
        next(d.decoded(seven(), "7zip", 10, lambda: True, guard))
    assert not guard.active and guard.result.decoder_runs == 1


@pytest.mark.parametrize("target", ["SetInformationJobObject", "AssignProcessToJobObject"])
def test_fail_closed(tmp_path, target):
    p = tmp_path / "seven.7z"
    p.write_bytes(seven())
    guard = scan.Scanner(demo_catalog())
    with patch.object(d.jobs, target, side_effect=win32api.error(5, "test", "test")):
        r = guard.run([p])
    assert not guard.guard.active and not r.decoder_runs
    assert r.checked == r.skipped == 1 and "Windows" in r.errors[0][1]


@pytest.mark.skipif(
    not (Path(win32api.GetSystemDirectory()) / "archiveint.dll").exists(), reason="Нет DLL"
)
def test_seven_codecs_and_measurements(tmp_path):
    group = codec_samples(tmp_path)
    before = {p: p.read_bytes() for p in group.iterdir()}
    s = scan.Scanner(demo_catalog())
    r = s.run([group])
    assert not s.guard.active and r.decoder_runs == 7 and not r.decoder_unmeasured
    assert r.members_checked == 21 and r.checked == 27 and not r.skipped
    assert len(r.hits) == 7 and any("последний" in h.path for h in r.hits)
    assert before == {p: p.read_bytes() for p in group.iterdir()}
    metrics.finish(r, 0)
    assert r.peak_bytes > r.decoder_peak > 0
    assert "декодирования" in " ".join(metrics.lines(asdict(r)))


def test_quota_confirmed():
    h = d.job()
    try:
        info = d.jobs.QueryInformationJobObject(h, d.jobs.JobObjectExtendedLimitInformation)
        assert info["JobMemoryLimit"] == d.MEMORY == 192 * 1024**2
        limits = info["BasicLimitInformation"]
        assert limits["LimitFlags"] & d.jobs.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        assert limits["ActiveProcessLimit"] == 5
    finally:
        h.Close()


def test_mailbox():
    box = bytearray(d.CAPACITY)
    d.put(box, b"B", bytes(d.CHUNK))
    assert d.get(box) == (b"B", bytes(d.CHUNK), 0)
    with pytest.raises(ValueError):
        d.put(box, b"D", bytes(d.CHUNK + 1))
    d.HEADER.pack_into(box, 0, b"B", d.CHUNK + 1, 0)
    with pytest.raises(ValueError):
        d.get(box)


@pytest.mark.parametrize(
    "tag,payload,count",
    [(b"E", b"data", 1), (b"B", b"", 1), (b"H", b"", 1), (b"H", b"x", 0), (b"H", bytes(16385), 1)],
)
def test_bad_header(tag, payload, count):
    with pytest.raises(ValueError):
        next(d.records(lambda *a: (tag, payload, 3), count))


@pytest.mark.parametrize("code,data", [(b"H", b"bad"), (b"B", b""), (b"Z", b"bad")])
def test_bad_blocks(code, data):
    packets = iter([(b"H", b"file", 7), (code, data, 0)])
    _, _, blocks = next(d.records(lambda *a: next(packets), 1))
    with pytest.raises(ValueError):
        next(blocks)


def test_invalid_channel(monkeypatch):
    monkeypatch.delenv(d.CHANNEL, raising=False)
    assert not d.internal()
    monkeypatch.setenv(d.CHANNEL, "invalid")
    assert d.internal() and d.CHANNEL not in os.environ


def test_bad_size():
    with pytest.raises(ValueError):
        next(d.decoded(b"", "rar", 2, lambda: False, None))


def test_unmeasured():
    r = scan.Result(decoder_runs=1)
    guard = d.Guard(r)
    guard.active.append(None)
    with patch.object(
        d.process, "GetProcessMemoryInfo", side_effect=win32api.error(1, "test", "test")
    ):
        guard.measure()
    assert r.decoder_unmeasured and "недоступны" in " ".join(metrics.lines(asdict(r)))


@pytest.mark.skipif(
    not (Path(win32api.GetSystemDirectory()) / "archiveint.dll").exists(), reason="Нет DLL"
)
def test_pause_between_requests(monkeypatch):
    guard = d.Guard(scan.Result())
    stream = d.decoded(seven(), "7zip", 10, lambda: False, guard)
    try:
        _, size, blocks = next(stream)
        guard.remaining = 0.25
        time.sleep(0.35)
        assert len(b"".join(blocks)) == size
    finally:
        stream.close()
    assert not guard.active and not guard.result.decoder_timeouts


@pytest.fixture(scope="module")
def limits(tmp_path_factory):
    from tools.lab_depth import samples

    folder = tmp_path_factory.mktemp("depth")
    samples(folder)
    return folder


@pytest.mark.skipif(
    not (Path(win32api.GetSystemDirectory()) / "archiveint.dll").exists(), reason="Нет DLL"
)
@pytest.mark.parametrize(
    "name,runs,members,reason",
    [
        ("Five", 5, 5, ""),
        ("Six", 5, 5, "глубина"),
        ("Exact", 1, 1, ""),
        ("Over", 1, 0, "ограничения распаковки"),
        ("Wrong", 1, 0, "вложения"),
        ("Ratio", 1, 0, "ограничения распаковки"),
    ],
)
def test_depth_and_size(limits, name, runs, members, reason):
    s = scan.Scanner(demo_catalog())
    r = s.run([limits / (name + ".7z")])
    assert not s.guard.active and not r.decoder_unmeasured and r.decoder_peak
    assert r.decoder_runs == runs and not r.decoder_timeouts
    assert r.checked == members + 1 and r.members_checked == members
    assert bool(r.hits) == (name == "Five")
    if reason:
        assert r.skipped == 1 and reason in r.errors[0][1]
    else:
        assert not r.skipped
    if name == "Exact":
        assert r.archive_formats["7zip"]["bytes"] == scan.MEMBER_LIMIT
