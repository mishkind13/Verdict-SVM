"""Проверка последствий отказов на изолированных каталогах с безвредными примерами."""

import hashlib
import json
import secrets
from unittest.mock import patch

import pytest

from tools.lab_reports import review
from verdict import ledger, metrics, storage, system, vault
from verdict.samples import demo_catalog, examples
from verdict.scan import Result, Scanner, inspect_sector
from verdict.storage import Storage, stamp


def quick(password, salt):
    raw = bytearray(hashlib.sha512(password.encode() + salt).digest())
    return raw[:32], raw[32:]


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "keys", quick)
    root = tmp_path / "Данные"
    s = Storage(root)
    db = demo_catalog()
    p = examples(s.lab) / "Контроль.txt"
    r = Scanner(db).run([p])
    metrics.finish(r, 0)
    doc = s.finish(db, "Учебный пример", [p], stamp(), r)
    pw = secrets.token_hex(14)
    try:
        yield s, p, pw, doc, doc["result"]["hits"][0]
    finally:
        s.con.close()


def interrupted(s, function, target, method, *args):
    with (
        patch.object(target, method, side_effect=InterruptedError),
        pytest.raises(InterruptedError),
    ):
        function(s, *args)
    assert s.valid()
    return ledger.pending(s)[0]


@pytest.mark.parametrize("cut", ["publish", "commit", "stage", "duplicate"])
def test_restart_put(case, cut):
    s, p, pw, doc, hit = case
    if cut == "duplicate":
        original = vault.disposition
        calls = []

        def keep(handle, remove):
            calls.append(remove)
            if len(calls) == 3:
                raise InterruptedError
            original(handle, remove)

        with patch.object(vault, "disposition", keep), pytest.raises(InterruptedError):
            vault.isolate(s, doc, hit, pw)
    else:
        obj, name = {
            "publish": (vault, "publish"),
            "commit": (ledger, "complete"),
            "stage": (s, "stage"),
        }[cut]
        interrupted(s, vault.isolate, obj, name, doc, hit, pw)
    assert not vault.entries(s)
    s.con.close()
    with pytest.raises(ValueError):
        review(s.root)
    s = Storage(s.root)
    try:
        job = ledger.pending(s)[0]
        assert pw not in repr(job) and "VERDICT-SVM-CHECK" not in repr(job)
        with pytest.raises(ValueError, match="сверку"):
            vault.isolate(s, doc, hit, pw)
        with pytest.raises(ValueError, match="пароль"):
            vault.reconcile(s, pw + "0", job)
        with pytest.raises(ValueError, match="изменилось"):
            vault.reconcile(s, pw, {})
        vault.reconcile(s, pw, job)
        assert not ledger.pending(s)
        assert bool(vault.entries(s)) == (cut != "publish")
        assert p.exists() == (cut in ("publish", "duplicate"))
        action = s.read(doc["id"])["result"]["hits"][0]["action"]
        assert action == {
            "publish": "Без изменений",
            "duplicate": "Копия в карантине · проверьте исходный путь",
        }.get(cut, "В карантине")
        if vault.entries(s):
            vault.verify_entry(s, job["meta"]["id"], pw)
        with pytest.raises(ValueError):
            vault.reconcile(s, pw, job)
    finally:
        s.close()
    review(s.root)


@pytest.mark.parametrize("damage", ["proof", "payload", "vqr", "original", "format", "missing"])
def test_tampering(case, damage):
    s, p, pw, doc, hit = case
    obj, name = (vault, "publish") if damage == "original" else (ledger, "complete")
    job = interrupted(s, vault.isolate, obj, name, doc, hit, pw)
    if damage == "original":
        p.write_bytes(b"edited")
    if damage == "proof":
        s.con.execute("UPDATE vault_pending SET proof=zeroblob(32)")
    if damage == "payload":
        job["op"] = "erase"
        s.con.execute("UPDATE vault_pending SET payload=?", (storage.encode(job),))
    if damage == "format":
        s.con.execute("UPDATE vault_pending SET payload='null'")
    if damage == "vqr":
        next(s.demo_vault.glob("*.vqr")).write_bytes(b"edited")
    if damage == "missing":
        next(s.demo_vault.glob("*.vqr")).unlink()
    s.con.commit()

    def snapshot():
        return {f: f.read_bytes() for f in s.lab.rglob("*") if f.is_file()}

    before = snapshot()
    with pytest.raises(ValueError):
        vault.reconcile(s, pw, job)
    assert before == snapshot() and not vault.entries(s) and s.valid()
    assert s.con.execute("SELECT COUNT(*) FROM vault_pending").fetchone() == (1,)


@pytest.mark.parametrize("cut", ["write", "duplicate", "unrelated", "commit", "edited", "missing"])
def test_restore(case, cut):
    s, p, pw, doc, hit = case
    uid = vault.isolate(s, doc, hit, pw)
    if cut == "duplicate":
        original = vault.disposition
        calls = []

        def stop(handle, remove):
            calls.append(remove)
            if len(calls) == 3:
                raise InterruptedError
            original(handle, remove)

        with patch.object(vault, "disposition", stop), pytest.raises(InterruptedError):
            vault.release(s, uid, pw)
        job = ledger.pending(s)[0]
    else:
        obj, name = (vault, "publish") if cut in ("write", "unrelated") else (ledger, "complete")
        job = interrupted(s, vault.release, obj, name, uid, pw)
    if cut in {"unrelated", "edited"}:
        p.write_bytes(b"edited")
    if cut == "missing":
        p.unlink()
    if cut in {"edited", "missing"}:
        with pytest.raises(ValueError):
            vault.reconcile(s, pw, job)
        assert ledger.pending(s)
        return
    vault.reconcile(s, pw, job)
    assert not ledger.pending(s) and bool(vault.entries(s)) == (cut != "commit")
    assert p.exists() == (cut != "write")
    if p.exists():
        assert p.read_bytes() == (b"edited" if cut == "unrelated" else vault.ALLOWED[p.name])
    s.close()
    review(s.root)


@pytest.mark.parametrize("cut", ["before", "zero", "after", "swap", "partial"])
def test_erase(case, cut):
    s, p, pw, doc, hit = case
    uid = vault.isolate(s, doc, hit, pw)
    f = s.demo_vault / (uid + ".vqr")
    obj, name = (
        (ledger, "complete")
        if cut == "after"
        else (vault, "erase" if cut == "before" else "disposition")
    )
    job = interrupted(s, vault.release, obj, name, uid, pw, True)
    if cut in {"swap", "partial"}:
        data = f.read_bytes()
        if cut == "swap":
            f.rename(f.with_suffix(".other"))
            f.write_bytes(data)
        else:
            f.write_bytes(b"X" + data[1:])
        before = f.read_bytes()
        with pytest.raises(ValueError):
            vault.reconcile(s, pw, job)
        assert f.read_bytes() == before and ledger.pending(s)
        return
    vault.reconcile(s, pw, job)
    assert not f.exists() and not p.exists() and not vault.entries(s)
    assert s.read(doc["id"])["result"]["hits"][0]["action"] == "Удалено из карантина"
    s.close()
    review(s.root)


@pytest.mark.parametrize("physical", [True, False])
def test_sector(case, monkeypatch, physical):
    monkeypatch.setattr(vault, "require_admin", lambda: None)
    s, _, pw, _, _ = case
    db = demo_catalog()
    label = "Учебный MBR"
    data = bytes(510) + b"\x55\xaa"
    result = Result()
    inspect_sector(label, data, db, result, physical=physical)
    mode = system.BOOT if physical else "Образ сектора"
    doc = s.finish(db, mode, [label], stamp(), result)
    if physical:
        mixed = s.finish(db, "Образ сектора", [label], stamp(), result)
        with pytest.raises(ValueError, match="Повторите проверку образа"):
            vault.reserve(s, mixed, {label: data}, pw)
        assert not vault.entries(s)
    job = interrupted(s, vault.reserve, ledger, "complete", doc, {label: data}, pw)
    vault.reconcile(s, pw, job)
    assert bool(job["meta"].get("image")) == (not physical)
    job = interrupted(s, vault.release, ledger, "complete", job["meta"]["id"], pw)
    vault.reconcile(s, pw, job)
    assert (
        next(s.reports.glob("*.img")).read_bytes() == data and vault.baselines(s) == result.sectors
    )


def test_second_export_fails(case):
    s, p, pw, doc, hit = case
    original = storage.os.replace

    def fail(src, dst):
        if dst.suffix == ".html":
            raise PermissionError
        original(src, dst)

    with patch.object(storage.os, "replace", fail):
        vault.isolate(s, doc, hit, pw)
        assert not ledger.pending(s) and s.retry_exports() == 1
    assert not list(s.reports.glob("*.tmp"))
    s.close()
    with pytest.raises(ValueError, match="Экспорт"):
        review(s.root)
    s = Storage(s.root)
    assert s.retry_exports() == 0
    assert json.loads(next(s.reports.glob("*.json")).read_text(encoding="utf-8")) == s.read(
        doc["id"]
    )
    s.close()
    review(s.root)
    (s.demo_vault / "unknown.vqr").write_bytes(b"extra")
    with pytest.raises(ValueError, match="Состав"):
        review(s.root)


@pytest.mark.parametrize("damage", ["none", "tail", "prefix", "meta", "legacy", "other"])
def test_split_erase(case, damage):
    s, _, pw, doc, hit = case
    uid = vault.isolate(s, doc, hit, pw)
    f = s.demo_vault / (uid + ".vqr")
    before = f.read_bytes()
    write = vault.zero_block

    def stop(handle, size):
        write(handle, size)
        vault.win32file.FlushFileBuffers(handle)
        raise InterruptedError

    with patch.object(vault, "zero_block", stop), pytest.raises(InterruptedError):
        vault.release(s, uid, pw, True)
    assert f.read_bytes() == bytes(32) + before[32:]
    root = s.root
    s.con.close()
    s = Storage(root)
    try:
        job = ledger.pending(s)[0]
        if damage == "none":
            vault.reconcile(s, pw, job)
            assert not f.exists() and not ledger.pending(s) and not vault.entries(s)
            return
        if damage == "tail":
            f.write_bytes(f.read_bytes()[:-1] + bytes([before[-1] ^ 1]))
        if damage == "prefix":
            f.write_bytes(b"A" + f.read_bytes()[1:])
        if damage == "other":
            f.rename(f.with_suffix(".orig"))
            f.write_bytes(bytes(32) + before[32:])
        if damage in {"meta", "legacy"}:
            if damage == "meta":
                job["blocks"][1] = "0" * 64
            else:
                del job["blocks"]
            s.con.execute("UPDATE vault_pending SET payload=?", (storage.encode(job),))
            if damage == "legacy":
                pair = vault.keys(pw, bytes.fromhex(job["salt"]))
                s.con.execute(
                    "UPDATE vault_pending SET proof=?",
                    (ledger.proof(pair[1], storage.encode(job)),),
                )
            s.con.commit()
        current = f.read_bytes()
        with pytest.raises(ValueError):
            vault.reconcile(s, pw, job)
        assert f.read_bytes() == current and vault.entries(s) and ledger.pending(s)
    finally:
        s.close()


@pytest.mark.parametrize("size", [45, 65, 131072, 131073, 16777260])
def test_erase_boundaries(size):
    raw = b"X" * size
    parts = list(ledger.chunks(size))
    assert all(0 < part.stop - part.start <= 65536 for part in parts)
    job = {"blocks": [hashlib.sha256(raw[part]).hexdigest() for part in parts]}
    assert ledger.interrupted_erase(bytes(parts[0].stop) + raw[parts[0].stop :], job)
    assert not ledger.interrupted_erase(raw[: parts[1].start] + bytes(size - parts[1].start), job)
    assert not ledger.interrupted_erase(bytes(1) + raw[1:], job)


def test_sqlite_full_then_retry(case):
    import sqlite3

    s, p, _, doc, hit = case
    count = s.con.execute("PRAGMA page_count").fetchone()[0]
    s.con.execute(f"PRAGMA max_page_count={count}")
    next_doc = dict(doc, id="a" * 20)
    next_doc["result"]["details"] = ["x" * 200000]
    events = s.recent()
    with pytest.raises(sqlite3.OperationalError) as err:
        s.commit_report(next_doc)
    assert err.value.sqlite_errorcode == sqlite3.SQLITE_FULL
    assert s.history() == [doc["id"]] and s.recent() == events and s.valid()
    s.con.execute("PRAGMA max_page_count=50000")
    s.commit_report(next_doc)
    assert len(s.history()) == 2 and s.valid()


def test_no_space_for_vault(case, monkeypatch):
    from types import SimpleNamespace

    s, p, pw, doc, hit = case
    raw = p.read_bytes()
    monkeypatch.setattr(
        storage.shutil, "disk_usage", lambda _: SimpleNamespace(free=storage.MARGIN + 5)
    )
    with pytest.raises(ValueError, match="места"):
        vault.isolate(s, doc, hit, pw)
    assert not ledger.pending(s) and not vault.entries(s) and raw == p.read_bytes()


def test_log_full(case, monkeypatch):
    import sqlite3

    s, *_ = case

    def full(*args):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(s, "log", full)
    assert not s.try_log("test")
    s.close()
    with pytest.raises(sqlite3.ProgrammingError):
        s.history()


@pytest.mark.parametrize("reason", ["absent", "wrong", "denied"])
def test_volume_unavailable(case, reason):
    s, p, pw, doc, hit = case
    uid = vault.isolate(s, doc, hit, pw)
    meta = vault.verify_entry(s, uid, pw)
    serial = meta["volume_serial"]
    container = s.demo_vault / (uid + ".vqr")
    saved = container.read_bytes()
    options = {
        "absent": (vault.win32file, "GetDriveType", {"return_value": 1}, vault.NO_VOLUME),
        "wrong": (
            vault.win32api,
            "GetVolumeInformation",
            {"return_value": ("other", serial ^ 1)},
            vault.WRONG_VOLUME,
        ),
        "denied": (
            vault.win32api,
            "GetVolumeInformation",
            {"side_effect": PermissionError},
            vault.NO_VOLUME,
        ),
    }
    obj, method, kwargs, expected = options[reason]
    real = vault.check_volume

    def simulate(path, expected):
        with patch.object(obj, method, **kwargs):
            real(path, expected)

    with patch.object(vault, "check_volume", simulate), pytest.raises(ValueError) as err:
        vault.release(s, uid, pw)
    assert str(err.value) == expected and not p.exists() and container.read_bytes() == saved
    assert not ledger.pending(s) and vault.entries(s) == [meta]
    vault.release(s, uid, pw)
    assert p.read_bytes() == vault.ALLOWED[p.name] and not vault.entries(s)


def test_wrong_volume_after_create(case):
    s, p, pw, doc, hit = case
    uid = vault.isolate(s, doc, hit, pw)
    serial = vault.entries(s)[0]["volume_serial"]
    with (
        patch.object(vault, "serial", return_value=serial ^ 1),
        patch.object(vault.win32file, "WriteFile", side_effect=AssertionError),
        pytest.raises(ValueError, match="другому тому"),
    ):
        vault.release(s, uid, pw)
    assert not p.exists()
    job = ledger.pending(s)[0]
    assert job["op"] == "restore"
    vault.reconcile(s, pw, job)
    assert not ledger.pending(s) and vault.verify_entry(s, uid, pw)
    vault.release(s, uid, pw)
    assert p.read_bytes() == vault.ALLOWED[p.name]


def test_volume_retry_pending(case):
    s, p, pw, doc, hit = case
    uid = vault.isolate(s, doc, hit, pw)
    job = interrupted(s, vault.release, ledger, "complete", uid, pw)
    before = p.stat().st_ino
    with (
        patch.object(vault, "check_volume", side_effect=ValueError(vault.NO_VOLUME)),
        pytest.raises(ValueError, match="недоступен"),
    ):
        vault.reconcile(s, pw, job)
    assert ledger.pending(s)[0] == job and vault.entries(s)
    vault.reconcile(s, pw, job)
    assert not ledger.pending(s) and p.stat().st_ino == before and not vault.entries(s)


def test_legacy_volume_missing_serial(case):
    s, p, pw, doc, hit = case
    original = vault.seal

    def legacy(store, meta, *args):
        del meta["volume_serial"]
        return original(store, meta, *args)

    with patch.object(vault, "seal", legacy):
        uid = vault.isolate(s, doc, hit, pw)
    vault.release(s, uid, pw)
    assert p.read_bytes() == vault.ALLOWED[p.name]


def test_history_cache_legacy(case):
    s, p, pw, doc, hit = case
    initial = s.brief(doc)
    with s.con:
        s.con.execute("DROP TABLE scan_summary")
    s.close()
    other = Storage(s.root)
    try:
        assert other.summaries() == [initial]
        with patch.object(other, "read", side_effect=AssertionError):
            assert other.summaries() == [initial]
            doc["result"]["stopped"] = True
            other.save(doc)
            assert other.summaries() == [(*initial[:-1], 1)]
    finally:
        other.close()


def test_streaming_exports(case):
    s, p, pw, doc, hit = case
    r = doc["result"]
    r["hits"] = [dict(hit, path=f"Тест<{i}>.txt") for i in range(520)]
    r["sectors"] = {"z": "0", "a": "1"}
    with (
        patch.object(storage, "as_html", side_effect=AssertionError),
        patch.object(s, "read", side_effect=AssertionError),
    ):
        s.save(doc)
    files = sorted(s.reports.iterdir())
    first = [x.read_bytes() for x in files]
    assert len(files) == 2 and "&lt;519&gt;" in files[0].read_text(encoding="utf-8")
    assert json.loads(files[1].read_bytes()) == doc
    with s.con:
        s.stage(doc)
    assert s.retry_exports() == 0 and [x.read_bytes() for x in files] == first
    with patch.object(storage.os, "replace", side_effect=OSError):
        s.save(doc)
    assert not list(s.reports.glob("*.tmp"))
    assert [x.read_bytes() for x in files] == first and s.retry_exports() == 0
