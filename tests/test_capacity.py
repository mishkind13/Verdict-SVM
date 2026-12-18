"""Граничные условия версии 0.7. Только временные синтетические данные."""

import threading
import zipfile
from contextlib import nullcontext
from dataclasses import asdict
from hashlib import sha256
from unittest.mock import Mock

import pytest
import yara

from tools.lab_archives import samples
from tools.media import large_exercise
from verdict import memory, metrics, scan
from verdict.samples import demo_catalog
from verdict.storage import Storage, as_html

KNOWN = b"VERDICT-SVM-CHECK-01"
MARK = b"VERDICT-SVM-LAB-MARKER-02"


def test_extended_archive(tmp_path):
    p = tmp_path / "big.archive"
    large_exercise(p)
    r = scan.Scanner(demo_catalog()).run([p])
    assert (r.checked, r.skipped, r.expanded_archives, r.expanded_members) == (4502, 0, 1, 4501)
    assert r.hits[0].path.endswith("last.txt")
    assert r.hits[0].method == "SHA-256"
    assert r.expanded_issues == 0 and r.large_scanned == r.yara_files == 1
    assert "4501" in " ".join(metrics.lines(asdict(r)))
    assert list(tmp_path.iterdir()) == [p]


@pytest.mark.parametrize("count", [8192, 8193])
def test_directory_count(count, tmp_path):
    p = tmp_path / "dir.zip"
    with zipfile.ZipFile(p, "x") as z:
        for i in range(count):
            z.writestr(f"{i}.txt", b"a")
    if count == 8192:
        assert scan.zip_directory(p.read_bytes()) == count
    else:
        with pytest.raises(ValueError, match="лимит"):
            scan.zip_directory(p.read_bytes())


def test_size_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "BUDGET", 45)
    p = tmp_path / "sum.zip"
    with zipfile.ZipFile(p, "x") as z:
        z.writestr("a", KNOWN)
        z.writestr("b", b"A" * 30)
        z.writestr("c", KNOWN)
    r = scan.Scanner(demo_catalog()).run([p])
    assert (r.members_checked, r.members_skipped, len(r.hits)) == (2, 1, 2)
    assert r.errors[0][0].endswith(" → b")


@pytest.mark.parametrize("allowed", [True, False])
def test_end_marker_and_quota(allowed, monkeypatch, tmp_path):
    # Прежняя граница проходит внутри полезных данных. Проверяется полная длина файла.
    p = tmp_path / "ordinary.txt"
    with p.open("wb") as stream:
        stream.write(b"start")
        stream.seek(scan.MAP_GUARD)
        stream.write(MARK)
    db = demo_catalog()
    db.rules = yara.compile(
        source='rule Test_Frame { strings: $a = "start" $b = "VERDICT-SVM-LAB-MARKER-02" condition: $a at 0 and $b at 134217728 and filesize == 134217753 }'
    )
    guard = Mock(return_value=allowed)
    monkeypatch.setattr(scan, "bound_memory", guard)
    r = scan.Scanner(db).run([p])
    guard.assert_called_once_with()
    assert r.files_hashed == 1
    assert r.yara_files == r.checked == r.extended_yara == int(allowed)
    assert r.skipped == r.hash_only == int(not allowed)
    if allowed:
        assert [h.name for h in r.hits] == ["Test_Frame"]
        assert r.max_yara_bytes == p.stat().st_size
    else:
        assert "памяти" in r.errors[0][1] and not r.hits


@pytest.mark.parametrize("size", [scan.YARA_LIMIT, scan.YARA_LIMIT + 1])
def test_exact_yara_limit(size, monkeypatch):
    s = scan.Scanner(demo_catalog())
    monkeypatch.setattr(scan, "bound_memory", lambda: True)
    with pytest.MonkeyPatch.context() as ctx:
        fake = Mock(return_value=nullcontext(MARK))
        ctx.setattr(scan.mmap, "mmap", fake)
        sig, error = s.match_file(Mock(), size, None)
    if size == scan.YARA_LIMIT:
        assert sig == "Test_Verdict_Marker" and not error
        assert fake.call_args.args[1] == size
    else:
        assert not sig and "1 ГиБ" in error
        assert not fake.called


@pytest.mark.parametrize("failure", [yara.TimeoutError, OSError, MemoryError])
def test_yara_failure_retains_hash(tmp_path, failure):
    db = demo_catalog()
    db.rules = Mock()
    db.rules.match.side_effect = failure
    p = tmp_path / "normal.txt"
    p.write_bytes(MARK)
    r = scan.Scanner(db).run([p])
    assert (r.files_hashed, r.yara_files, r.hash_only, r.checked, r.skipped) == (1, 0, 1, 0, 1)
    assert failure.__name__ in r.errors[0][1] and not r.hits


def test_archive_after_outer_timeout(tmp_path):
    p = tmp_path / "outer.zip"
    with zipfile.ZipFile(p, "x") as z:
        z.writestr("a.txt", KNOWN)
    db = demo_catalog()
    db.rules = Mock()
    db.rules.match.side_effect = yara.TimeoutError
    r = scan.Scanner(db).run([p])
    assert r.hash_only == 1 and r.checked == 1 and r.hits[0].kind == "Вложение"


@pytest.mark.parametrize("large", [True, False])
@pytest.mark.parametrize("repeat", [True, False])
def test_retry(tmp_path, monkeypatch, large, repeat):
    p = tmp_path / "change.txt"
    p.write_bytes(bytes(scan.PARALLEL_LIMIT if large else 0) + MARK)
    s = scan.Scanner(demo_catalog())
    original = s.read_file
    attempts = []

    def change(path, info):
        attempts.append(info)
        if len(attempts) == 1 or repeat:
            path.write_bytes(KNOWN + b"x" * (len(attempts) - 1))
        return original(path, info)

    monkeypatch.setattr(s, "read_file", change)
    r = s.run([p])
    assert len(attempts) == 2 and r.retries == 1
    assert r.retry_success == r.checked == r.files_hashed == int(not repeat)
    if repeat:
        assert r.skipped == 1 and not r.hits
    else:
        assert len(r.hits) == 1 and r.hits[0].digest == sha256(KNOWN).hexdigest()
        assert r.hashed_bytes == len(KNOWN) and not r.skipped


def test_cancel_before_retry(tmp_path, monkeypatch):
    p = tmp_path / "a.txt"
    p.write_bytes(MARK)
    stop = threading.Event()
    s = scan.Scanner(demo_catalog(), cancel=stop.is_set)

    def cancel(*args):
        stop.set()
        raise scan.SourceChanged()

    monkeypatch.setattr(s, "read_file", cancel)
    r = s.run([p])
    assert r.stopped and not r.retries and not r.hits


@pytest.mark.parametrize(
    "flag,low,high,success,calls",
    [
        (0, 1, 30, True, 1),
        (4, 1, 50, True, 0),
        (5, 1, 2**30, True, 1),
        (0, 2**30, 2**30, False, 0),
        (1, 1, 20, False, 1),
    ],
)
def test_memory_quota(flag, low, high, success, calls):
    api = Mock()

    def read(_, minimum, maximum, flags):
        minimum._obj.value = low
        maximum._obj.value = high
        flags._obj.value = flag
        return True

    api.GetProcessWorkingSetSizeEx.side_effect = read
    api.SetProcessWorkingSetSizeEx.return_value = success
    assert memory.quota(api) == success
    assert api.SetProcessWorkingSetSizeEx.call_count == calls
    if calls:
        assert api.SetProcessWorkingSetSizeEx.call_args.args[1:] == (
            low,
            memory.WORKING_SET,
            4 | (flag & 1),
        )


def test_memory_refusal():
    api = Mock()
    api.GetProcessWorkingSetSizeEx.return_value = False
    assert not memory.quota(api) and not api.SetProcessWorkingSetSizeEx.called


def test_report_fields(tmp_path):
    r = scan.Result(
        files_hashed=2,
        yara_files=2,
        retries=2,
        retry_success=1,
        extended_yara=1,
        max_yara_bytes=312 * 2**20,
        expanded_archives=1,
        expanded_members=4501,
    )
    store = Storage(tmp_path / "events")
    try:
        doc = store.finish(demo_catalog(), "Контроль", [tmp_path], "test", r)
        html = as_html(store.read(doc["id"]))
        assert "312.00 МиБ" in html and "1 из 2" in html and "4501" in html
        assert "до 128 МиБ" not in html
    finally:
        store.close()


def test_memory_binding(monkeypatch):
    api = Mock()
    api.GetProcessWorkingSetSizeEx.return_value = False
    get_api = Mock(return_value=api)
    monkeypatch.setattr(memory.ct, "WinDLL", get_api)
    assert not memory.bound_memory()
    get_api.assert_called_once_with("kernel32", use_last_error=True)
    assert (
        len(api.GetProcessWorkingSetSizeEx.argtypes)
        == len(api.SetProcessWorkingSetSizeEx.argtypes)
        == 4
    )
    assert (
        api.GetProcessWorkingSetSizeEx.call_args.args[0].value == memory.wintypes.HANDLE(-1).value
    )


def test_native_large(tmp_path):
    import os
    from pathlib import Path

    files = samples(tmp_path)
    assert all(scan.LIMIT < p.stat().st_size <= scan.ARCHIVE_LIMIT for p in files)
    db = demo_catalog()
    db.hashes[sha256(b"0123456789ABCDEF" * (18 * 65536)).hexdigest()] = "Test.Native"
    result = scan.Scanner(db).run(files)
    if (Path(os.environ["SystemRoot"]) / "System32" / "archiveint.dll").exists():
        assert result.checked == 4 and result.skipped == 0 and result.expanded_members == 2
        assert result.member_methods == {"7zip": 1, "rar": 1}
        assert len(result.hits) == 2 and all(h.kind == "Вложение" for h in result.hits)
    else:
        assert result.skipped == 1 and result.checked == 3
        assert result.member_methods == {"rar": 1}
    assert set(tmp_path.iterdir()) == set(files)


def test_changed_into_directory(tmp_path, monkeypatch):
    p = tmp_path / "current"
    p.write_bytes(MARK)
    scanner = scan.Scanner(demo_catalog())

    def change(path, info):
        path.unlink()
        path.mkdir()
        (path / "ignored.txt").write_bytes(KNOWN)
        raise scan.SourceChanged()

    monkeypatch.setattr(scanner, "read_file", change)
    r = scanner.run([p])
    assert (r.retries, r.retry_success, r.checked, r.skipped) == (1, 0, 0, 1)
    assert not r.hits and "Вместо файла" in r.errors[0][1]
