"""Регрессии 0.3. Все входные данные синтетические."""

import json
import ssl
from hashlib import sha256
from pathlib import Path

import pytest

from tools.lab_ai import issue
from tools.lab_series import with_token
from verdict import analysis as ai
from verdict.catalog import Catalog
from verdict.samples import demo_catalog
from verdict.scan import ARCHIVE_LIMIT, LIMIT, Result, Scanner, inspect_sector, windows_reference


def test_marker_after_buffer(tmp_path):
    p = tmp_path / "neutral.txt"
    with p.open("wb") as f:
        f.seek(LIMIT + 16)
        f.write(b"hello VERDICT-SVM-LAB-MARKER-02 end")
    r = Scanner(demo_catalog()).run([p])
    assert (r.checked, r.skipped, r.large_scanned, r.hash_only) == (1, 0, 1, 0)
    assert r.hits[0].method == "YARA" and r.hits[0].name == "Test_Verdict_Marker"
    assert r.processed_bytes == p.stat().st_size
    p.unlink()


def test_large_outer_only(tmp_path):
    p = tmp_path / "neutral.zip"
    with p.open("wb") as f:
        f.truncate(ARCHIVE_LIMIT + 1)
    r = Scanner(demo_catalog()).run([p])
    assert (r.checked, r.large_scanned, r.archive_limited, r.skipped) == (1, 1, 1, 1)
    assert "не распаковано" in r.errors[0][1]


@pytest.mark.parametrize(
    "vbr,end",
    [
        (False, 0x12C),
        (False, 0x162),
        (False, 0x163),
        (True, 0x183),
        (True, 0x180),
        (True, 0x18C),
        (True, 0x18A),
    ],
)
def test_windows_reference(vbr, end):
    data = b"abc" + (b"NTFS    " if vbr else b"abcdefgh") + bytes(501)
    digest = sha256(data[:3] + data[0x54:end] if vbr else data[:end]).hexdigest()
    label = "TEST VBR" if vbr else "TEST MBR"
    refs = {digest: label}
    assert windows_reference(data, vbr, refs) == label
    assert not windows_reference(b"!" + data[1:], vbr, refs)
    if vbr:
        assert not windows_reference(data[:3] + b"EXFAT   " + data[11:], vbr, refs)


def test_reference_does_not_hide_corruption():
    db = demo_catalog()
    result = Result()
    inspect_sector("dummy", bytes(512), db, result)
    assert result.hits and "Учебный эталон" in result.details[0]


def test_catalog_boot():
    for db in (Catalog(Path("assets")), Catalog.unpack(Path("assets/Update.vdb").read_bytes())):
        assert len(db.refs) == 7 and db.sector_count == 1
        assert list(db.sector_rules)[0].identifier == "OpenPetya_MBR_Stage1_v2"
        result = Result()
        inspect_sector("dummy", bytes(510) + b"\x55\xaa", db, result)
        assert not result.hits
        db.sector_rules = demo_catalog().rules
        data = b"VERDICT-SVM-LAB-MARKER-02".ljust(510, b" ")[:446] + bytes(64) + b"\x55\xaa"
        inspect_sector("dummy", data, db, result)
        assert "Test_Verdict_Marker" in result.hits[0].name


def test_pem(tmp_path):
    ctx, pem = issue(tmp_path)
    assert ctx.protocol == ssl.PROTOCOL_TLS_SERVER
    assert ssl.create_default_context(cadata=pem).check_hostname
    assert not (tmp_path / "key.pem").exists()
    assert "local" not in ai.SITES and not hasattr(ai, "certificate")


def test_cloud_schema():
    hit = {"name": "Test.Hash.01", "digest": "f" * 64, "kind": "Файл", "note": "Учебный файл"}

    def send(service, **opts):
        assert service == "giga" and "ca_pem" not in opts
        assert opts["body"]["model"] == "GigaChat"
        obj = {
            "description": "Тест",
            "category": "Класс не установлен",
            "false_positive": "недостаточно данных",
            "reason": "Текст",
            "severity": "низкий",
            "advice": "КАРАНТИН",
            "sources": ["База"],
        }
        return {"choices": [{"message": {"content": json.dumps(obj)}}]}

    result = ai.analyze(
        hit,
        ai.Settings(mode=ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *args: None,
        with_token(send),
    )
    assert result["mode"] == ai.CLOUD


@pytest.mark.parametrize(
    "valid,grounded,accepted", [(False, True, False), (True, False, False), (True, True, True)]
)
def test_only_verified_demo_restore(valid, grounded, accepted):
    hit = {
        "name": "Test.Hash.01",
        "digest": ai.DEMO_HASHES["Test.Hash.01"] if valid else "f" * 64,
        "kind": "Файл",
        "note": "Локальный вывод",
    }

    def send(service, **opts):
        assert service == "giga"
        obj = {
            "description": ai.DEMO_FIELDS["description"]["enum"][0]
            if grounded
            else "Выдуманные свойства файла",
            "category": "Учебный образец",
            "severity": "низкий",
            "reason": ai.DEMO_FIELDS["reason"]["enum"][0],
            "advice": "ВОССТАНОВИТЬ",
            "sources": ["База"],
        }
        return {"choices": [{"message": {"content": json.dumps(obj)}}]}

    answer = ai.analyze(
        hit,
        ai.Settings(mode=ai.CLOUD, key=ai.protect("lab-test-only"), models=("GigaChat",)),
        lambda *a: None,
        with_token(send),
    )
    assert (answer["mode"] == ai.CLOUD) == accepted
    if not valid:
        assert answer["advice"] == "КАРАНТИН"
    if not accepted:
        assert answer["description"] == "Локальный вывод"
