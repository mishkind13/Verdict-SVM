"""Постраничный просмотр и отказоустойчивость на временных синтетических данных."""

import json
import os
import subprocess
import sys
from unittest.mock import patch

import pytest

from tools.lab_reports import review
from verdict import storage
from verdict.samples import demo_catalog
from verdict.scan import Result
from verdict.storage import Storage, stamp


def seed(store, count):
    """Имитировать историю, не создавая тысячи отдельных файлов."""
    template = store.prepare(demo_catalog(), "Тест", ["sample"], stamp(), Result())
    with store.con:
        for i in range(count):
            template["id"] = f"{i:016x}"
            template["result"]["checked"] = i
            store.stage(template)
        store.con.execute("DELETE FROM exports")
    return template


@pytest.mark.parametrize("count", [0, 1, 99, 100, 101, 200, 201, 10003])
def test_history_boundaries(tmp_path, count):
    store = Storage(tmp_path / "test")
    try:
        seed(store, count)
        with patch.object(store, "read", side_effect=AssertionError):
            for requested in (-5, 0, 1, 50, 1000):
                page, total, rows, waiting = store.history_page(requested, 100)
                assert total == count and not waiting
                assert page == min(max(0, requested), max(0, (count - 1) // 100))
                assert [r[3] for r in rows] == list(reversed(range(count)))[
                    page * 100 : page * 100 + 100
                ]
    finally:
        store.close()


def test_old_history_lazy(tmp_path):
    store = Storage(tmp_path / "old")
    try:
        seed(store, 205)
        with store.con:
            store.con.execute("DELETE FROM scan_summary")
        with patch.object(store, "read", wraps=store.read) as load:
            assert len(store.history_page(2, 100)[2]) == 5
            assert len(store.history_page(2, 100)[2]) == 5
            assert load.call_count == 5
            assert len(store.history_page(0, 100)[2]) == 100
            assert load.call_count == 105
    finally:
        store.close()


def test_path_refusal_keeps_committed_session(tmp_path):
    s = Storage(tmp_path / "refused")
    try:
        doc = s.prepare(demo_catalog(), "Тест", ["example"], stamp(), Result())
        with patch.object(storage, "local", side_effect=ValueError("отказ")):
            s.commit_report(doc)
        assert s.history_page(0, 100)[3] == {doc["id"]}
        assert s.read(doc["id"]) == doc
        assert not list(s.reports.iterdir())
        assert s.retry_exports() == 0
        assert sum("Завершена проверка" in e[2] for e in s.recent()) == 1
        assert len(list(s.reports.iterdir())) == 2
    finally:
        s.close()


def test_multi_batch(tmp_path):
    store = Storage(tmp_path / "retry")
    try:
        seed(store, 71)
        ids = store.history()
        with store.con:
            store.con.executemany("INSERT INTO exports VALUES(?)", [(i,) for i in ids])
        seen = []
        progress = []

        def export(ident):
            seen.append(ident)
            if ident in (ids[0], ids[32], ids[70]):
                raise PermissionError
            with store.con:
                store.con.execute("DELETE FROM exports WHERE id=?", (ident,))

        with patch.object(store, "export", export):
            assert store.retry_exports(lambda: len(seen) == 33, progress.append) == 40
            assert seen == ids[:33]
            assert progress == [1, 10, 20, 30]
            seen.clear()
            assert store.retry_exports() == 3
            assert seen == [ids[0], ids[32], *ids[33:]]
        assert store.history_page(0, 100)[3] == {ids[0], ids[32], ids[70]}
        assert store.retry_exports() == 0
        assert store.valid()
    finally:
        store.close()


@pytest.mark.parametrize("point", ["transaction", "json", "html", "published"])
def test_crash_in_child(tmp_path, point):
    base = tmp_path / "interrupted"
    child = r"""
import os, sys
from pathlib import Path
from unittest.mock import patch
from verdict import storage
from verdict.scan import Result, Finding
from verdict.storage import Storage, stamp
from verdict.samples import demo_catalog

s = Storage(Path(sys.argv[1]))
point = sys.argv[2]
r = Result(checked=4000)
r.hits = [Finding(f'sample-{i}', 'Test', 'Вложение', 'a'*64, 'SHA-256', 'Тест') for i in range(r.checked)]
doc = s.prepare(demo_catalog(), 'Тест', ['synthetic'], stamp(), r)
orig_html = storage.html_parts
orig_replace = os.replace

def crash(*a):
    os._exit(47)

def partial_json(data, stream, **kwargs):
    stream.write('[' + '1,'*30000)
    stream.flush()
    crash()

def partial_html(data):
    for i,chunk in enumerate(orig_html(data)):
        if i==2000: crash()
        yield chunk

def done(src, dst):
    orig_replace(src, dst)
    if dst.suffix=='.html': crash()

stop = {
    'transaction': patch.object(s,'event',crash),
    'json': patch.object(storage.json,'dump',partial_json),
    'html': patch.object(storage,'html_parts',partial_html),
    'published': patch.object(os,'replace',done),
}
with stop[point]:
    s.commit_report(doc)
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", child, str(base), point],
        timeout=55,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert result.returncode == 47
    folder = base / "Отчёты"
    assert not list(folder.glob("*.tmp"))
    assert len(list(folder.glob("*.json"))) == int(point in ("html", "published"))
    assert len(list(folder.glob("*.html"))) == int(point == "published")
    store = Storage(base, retry_on_open=False)
    try:
        assert store.valid() and store.con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert len(store.history()) == int(point != "transaction")
        assert store.con.execute("SELECT COUNT(*) FROM exports").fetchone()[0] == int(
            point != "transaction"
        )
        if point == "transaction":
            assert len(store.recent()) == 2
            return
        assert store.retry_exports() == 0
        assert len(store.history()) == 1
        assert store.con.execute("SELECT count(*) FROM events").fetchone()[0] == 4003
        assert store.retry_exports() == 0
    finally:
        store.close()
    assert len(json.loads(next(folder.glob("*.json")).read_bytes())["result"]["hits"]) == 4000
    review(base)


@pytest.mark.parametrize("suffix", ["json", "html"])
def test_sync_failure_leaves_foreign_files(tmp_path, suffix):
    s = Storage(tmp_path / "refuse")
    try:
        report = s.prepare(demo_catalog(), "Серия", ["none"], stamp(), Result())
        s.save(report)
        old = {p.name: p.read_bytes() for p in s.reports.iterdir()}
        foreign = s.reports / "unused.tmp"
        foreign.write_bytes(b"untouched")
        report["mode"] = "Повтор"
        real = os.fsync
        calls = []

        def fail(fd):
            calls.append(fd)
            if len(calls) == (1 if suffix == "json" else 2):
                raise OSError("test")
            real(fd)

        with patch.object(storage.os, "fsync", fail):
            s.save(report)
        assert s.history_page(0, 100)[3] == {report["id"]}
        assert list(s.reports.glob("*.tmp")) == [foreign]
        path = s.reports / (report["id"] + "." + suffix)
        assert path.read_bytes() == old[path.name]
        assert s.retry_exports() == 0
        assert foreign.read_bytes() == b"untouched"
        assert path.read_bytes() != old[path.name]
    finally:
        s.close()
