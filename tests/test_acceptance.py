"""Проверки 0.4 на синтетических буферах. Доступ к устройствам подменён."""

import json
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from struct import pack_into
from types import SimpleNamespace
from zlib import crc32

import pytest

from tools.lab_series import with_token
from verdict import analysis as ai
from verdict import layout, metrics, system
from verdict.catalog import Catalog
from verdict.samples import demo_catalog
from verdict.scan import Result, Scanner, inspect_sector
from verdict.storage import Storage, as_html


def guid_partition_table():
    mbr = bytearray(512)
    mbr[450] = 238
    buf = bytearray(2048)
    buf[:8] = b"EFI PART"
    pack_into("<I", buf, 12, 92)
    pack_into("<QQQQ", buf, 24, 1, 100, 3, 95)
    pack_into("<QIII", buf, 72, 2, 4, 128, crc32(buf[512:1024]))
    pack_into("<I", buf, 16, crc32(buf[:92]))
    return mbr, buf


def test_table_and_gap():
    mbr, buf = guid_partition_table()
    result = Result()
    layout.inspect_prefix("record", mbr, buf, 512, demo_catalog(), result)
    assert result.prefix_bytes == 1024 and not result.hits
    assert "CRC32" in result.details[0]


@pytest.mark.parametrize("index,reason", [(15, "длина"), (24, "заголовка"), (530, "таблицы")])
def test_bad_crc(index, reason):
    mbr, buf = guid_partition_table()
    buf[index] ^= 1
    result = Result()
    layout.inspect_prefix("record", mbr, buf, 512, demo_catalog(), result)
    assert reason in result.hits[0].name and result.hits[0].indicator == "Boot.Layout"


def test_gap_pe():
    mbr, buf = guid_partition_table()
    buf[1024:1026] = b"MZ"
    assert layout.embedded_pe(buf) is None
    pack_into("<I", buf, 1084, 64)
    buf[1088:1090] = b"PE"
    pack_into("<H", buf, 1094, 1)
    pack_into("<H", buf, 1112, 0x10B)
    result = Result()
    layout.inspect_prefix("record", mbr, buf, 512, demo_catalog(), result)
    assert "1536" in result.hits[0].name
    assert result.hits[0].digest == sha256(buf).hexdigest()


def test_bounded_device(monkeypatch):
    sizes = []

    def fake(*args):
        sizes.append(args[3])
        return bytes(512)

    monkeypatch.setattr(system, "read_record", fake)
    scanner = Scanner(demo_catalog())
    disk = SimpleNamespace(Index=0, DeviceID="test", BytesPerSector=512)
    for first in (None, 511, 512, 1024, layout.MAX_PREFIX * 2):
        system.check_prefix(scanner, disk, first, bytes(512))
    assert sizes == [512, layout.MAX_PREFIX]
    assert scanner.result.skipped == 3


def test_sector_private():
    result = Result()
    inspect_sector("Private Disk X", bytes(512), demo_catalog(), result)
    hit = asdict(result.hits[0])
    config = ai.Settings(mode=ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",))
    calls = []

    def send(service, **kwargs):
        calls.append(json.loads(kwargs["body"]["messages"][1]["content"]))
        raise TimeoutError

    answer = ai.analyze(hit, config, lambda *a: None, with_token(send))
    assert answer["mode"] == ai.OFF and answer["advice"] == "КАРАНТИН"
    assert calls[0]["object"] == {
        "signature": "Boot.MBR",
        "type": "загрузочный сектор",
        "sha256": hit["digest"],
    }
    assert "Private" not in repr(calls)
    assert answer["context"] == []
    hit["indicator"] = "C:/private"
    with pytest.raises(ValueError):
        ai.context(hit)


def test_metrics(tmp_path):
    p = tmp_path / "test"
    p.write_bytes(b"test" * 1024)
    db = demo_catalog()
    r = Scanner(db).run([p])
    metrics.finish(r, 1.3)
    assert r.files_hashed == r.yara_files == 1
    assert r.hashed_bytes == 4096 and r.hash_mbps > 0 and r.peak_bytes > 0
    store = Storage(tmp_path / "events")
    report = store.finish(db, "Тест", [p], "test", r)
    assert "Сумма пиков процессов с запуска" in as_html(report)
    legacy = {**report, "result": dict(report["result"])}
    legacy["result"].pop("memory_samples")
    assert "Пик памяти с запуска" in as_html(legacy)
    assert store.read(report["id"])["result"]["startup_seconds"] == 1.3
    with pytest.raises(ValueError):
        store.save({**report, "id": "../x"})
    store.close()


def test_more_hashes():
    db = Catalog(Path("assets"))
    assert len(db.hashes) == 134597
    assert sum(n.startswith("Talos.Emotet.") for n in db.hashes.values()) == 2319
    assert sum(n.startswith("Talos.ZingoStealer.") for n in db.hashes.values()) == 349
