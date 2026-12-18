"""Проверки автоматической локальной оценки на метаданных и безопасных заглушках."""

from hashlib import sha256
from pathlib import Path

import pytest

from verdict import analysis as ai
from verdict import neural as nn
from verdict import publisher
from verdict.catalog import Catalog
from verdict.scan import Scanner
from verdict.storage import Storage, as_html


@pytest.fixture(scope="module")
def db():
    return Catalog(Path("assets"))


def batch(db, *rules):
    s = Scanner(db)
    for rule in rules:
        s.check("fixture.dat", None, "a" * 64, 0, signature=rule)
    return s.result


def test_catalog(db):
    result = batch(db, *(r.identifier for r in db.rules))
    ai.automatic(result, ai.Settings(), db, False, lambda: False)
    assert result.auto_analysis["neural"] == len(result.hits) == 3344
    assert sum("limited" in h.analysis for h in result.hits) == 2459
    for hit in result.hits:
        a = hit.analysis
        assert a["automatic"] and a["mode"] == ai.BUILTIN
        assert hit.baseline and hit.action == "Без изменений"
        ai.CHECK.validate({k: a[k] for k in ai.SCHEMA["required"]})


def test_ssd_metadata(db, tmp_path):
    result = batch(db, *nn.SPECIFIC)
    ai.automatic(result, ai.Settings(), db, False, lambda: False)
    store = Storage(tmp_path / "data")
    try:
        report = store.finish(db, "Выборочная", [], "test", result)
        assert store.valid() and store.read(report["id"]) == report
        html = as_html(report)
        assert nn.MODEL in html and "Автоматически" in html
        for hit in result.hits:
            tag, family = nn.SPECIFIC[hit.name]
            assert family in hit.note and family in html
            assert hit.analysis["profile"] == tag
            assert ("limited" in hit.analysis) == (tag == "Signal")
    finally:
        store.close()


@pytest.mark.parametrize("mode", [ai.OFF, ai.CLOUD, ai.BUILTIN])
def test_local(db, mode, monkeypatch):
    result = batch(db, next(iter(nn.SPECIFIC)))
    monkeypatch.setattr(ai, "reveal", lambda *_: pytest.fail("Доступ к ключу"))
    monkeypatch.setattr(ai, "request", lambda *_: pytest.fail("Доступ к сети"))
    ai.automatic(result, ai.Settings(mode, b"unused"), db, False, lambda: False)
    a = result.hits[0].analysis
    assert a["mode"] == (ai.BUILTIN if mode == ai.BUILTIN else ai.OFF)
    assert ("cloud_pending" in a) == (mode == ai.CLOUD)
    assert not a["fallback"] and a["advice"] == "КАРАНТИН"


def test_reserve_and_stop(db):
    result = batch(
        db,
        ("SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1", "ESET_Kobalos_Ssh_Credential_Stealer"),
        "Unknown",
        "Unknown2",
    )
    ai.automatic(result, ai.Settings(), db, False, iter([False, False, True]).__next__)
    assert result.auto_analysis["reserve"] == 2 and result.auto_analysis["skipped"] == 1
    assert "разные" in result.hits[0].analysis["fallback_reason"]
    assert not result.hits[2].analysis and "F3" in result.details[-1]


def test_broken_weights(db, monkeypatch):
    monkeypatch.setattr(nn, "load", lambda: {})
    result = batch(db, *nn.SPECIFIC)
    ai.automatic(result, ai.Settings(), db, False, lambda: False)
    assert result.auto_analysis["reserve"] == 5
    assert all("весов" in h.analysis["fallback_reason"] for h in result.hits)


def test_publisher(tmp_path, monkeypatch):
    data = bytearray(256)
    data[:2] = b"MZ"
    data[60] = 64
    data[64:66] = b"PE"
    data[70] = 1
    data[84] = 96
    data[88:90] = bytes([11, 2])
    f = tmp_path / "fixture.dll"
    f.write_bytes(data)
    hit = {"kind": "Файл", "path": str(f), "digest": sha256(data).hexdigest()}
    monkeypatch.setattr(publisher, "verify", lambda *_: ("ok", "fixture"))
    assert publisher.inspect(hit) == ("ok", "fixture")
    f.write_bytes(data + b"x")
    assert "изменился" in publisher.inspect(hit)[0]
    hit["kind"] = "Вложение"
    assert not publisher.inspect(hit)[1]
