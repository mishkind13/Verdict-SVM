"""Проверка рабочего маршрута анализа в 0.24.0 без доступа к сети."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from tools.train_neural import build_rows
from verdict import analysis as ai
from verdict import neural as nn
from verdict import scan
from verdict.catalog import Catalog
from verdict.storage import Storage, as_html, stamp


@pytest.fixture(scope="module")
def dataset():
    db = Catalog(Path("assets"))
    return db, build_rows(db)[0]


def check(db, hit, mode=ai.BUILTIN, demo=False):
    block = Mock(side_effect=RuntimeError)
    original = hit.copy()
    result = ai.analyze(
        hit,
        ai.Settings(mode),
        lambda *_: None,
        send=block,
        catalog=db,
        demo_session=demo,
    )
    block.assert_not_called()
    assert original == hit
    assert "private" not in repr(result)
    return result


@pytest.mark.parametrize("index", range(72))
def test_priority_and_report(index, dataset, tmp_path):
    db, rows = dataset
    row = rows[index]
    h = dict(row["hit"], path="private.txt")
    a = check(db, h)
    assert a["severity"] == nn.LEVELS[row["target"][1]]
    assert a["mode"] in (ai.OFF, ai.BUILTIN)
    assert a["fallback"] == bool(a.get("fallback_reason"))
    assert a["model_version"] == nn.MODEL
    assert a["advice"] == "КАРАНТИН"
    assert 0 <= a["confidence"] <= 1 and a["threshold"] == nn.load()["threshold"]
    assert not a.get("simulation")
    if row["tag"] == "Backdoor" and row["role"] == "service":
        assert a["prediction"] == "высокий" and a["priority_rule"]
    if (row["tag"], row["role"]) in [("Trojan", "process"), ("Ransomware", "task")]:
        assert a["fallback"] and a["priority_rule"]
    store = Storage(tmp_path / "data")
    try:
        hit = scan.Finding(**h, analysis=a)
        report = store.finish(
            db, "Выборочная", ["private.txt"], stamp(), scan.Result(checked=1, hits=[hit])
        )
        saved = store.read(report["id"])
        assert saved["result"]["hits"][0]["analysis"] == a
        rendered = as_html(saved)
        assert nn.MODEL in rendered and all(t in rendered for t in ai.explanation(a).splitlines())
        assert store.valid()
    finally:
        store.close()


@pytest.mark.parametrize("failure", ["invalid", "timeout", "nan", "conflict"])
def test_failed_network_keeps_priority(failure, monkeypatch, dataset):
    db, rows = dataset
    hit = next(r["hit"] for r in rows if r["tag"] == "Ransomware" and r["role"] == "process")
    if failure == "invalid":
        monkeypatch.setattr(nn, "load", Mock(side_effect=ValueError))
    if failure == "timeout":
        monkeypatch.setattr(nn, "predict", Mock(side_effect=TimeoutError))
    if failure in ("nan", "conflict"):
        score = float("nan") if failure == "nan" else 0.999
        monkeypatch.setattr(nn, "predict", lambda *_: (("indicator", "medium", "source"), score))
    a = check(db, hit)
    assert a["fallback"] and a["mode"] == ai.OFF and a["fallback_reason"]
    assert a["severity"] == "критический" and a["priority_rule"]
    assert a["advice"] == "КАРАНТИН"
    json.dumps(a, allow_nan=False)


def test_off_and_no_legacy_server(monkeypatch, dataset):
    db, rows = dataset
    assert ai.Settings().mode == ai.BUILTIN
    assert set(ai.SITES) == {"oauth", "giga", "models"}
    spy = Mock(side_effect=AssertionError)
    monkeypatch.setattr(nn, "Advisor", spy)
    result = check(db, rows[0]["hit"], ai.OFF)
    assert result["mode"] == ai.OFF and not result["fallback"] and "model_version" not in result
    spy.assert_not_called()
    assert ai.summary({"mode": "Локальная модель"}) == "Локальная модель"


@pytest.mark.parametrize("name", list(ai.DEMO_HASHES))
def test_demo_scope(name, dataset):
    db, _ = dataset
    hit = {
        "kind": "Файл",
        "method": "YARA" if name.endswith("Marker") else "SHA-256",
        "name": name,
        "digest": ai.DEMO_HASHES[name],
        "note": "Контрольный текст",
    }
    valid = check(db, hit, demo=True)
    assert (
        valid["simulation"]
        and valid["severity"] == "низкий"
        and valid["preview"]["severity"] == "высокий"
    )
    assert "условное" in ai.explanation(valid)
    for result in (
        check(db, hit),
        check(db, dict(hit, digest="0" * 64), demo=True),
        check(db, hit, ai.OFF, True),
    ):
        assert "preview" not in result and result["mode"] == ai.OFF


@pytest.mark.parametrize("typ", ["MBR", "VBR"])
def test_no_sector_prediction(typ, dataset):
    db, _ = dataset
    result = check(
        db,
        {
            "name": "Private",
            "kind": typ,
            "indicator": "Boot." + typ,
            "digest": "0" * 64,
            "method": "YARA",
            "note": "Отклонение",
        },
    )
    assert result["fallback"] and "ручн" in result["reason"] and "ручн" in result["fallback_reason"]
    assert result["advice"] == "КАРАНТИН" and result["mode"] == ai.OFF
