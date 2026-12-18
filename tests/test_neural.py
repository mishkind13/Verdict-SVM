"""Воспроизводимость, разграничение данных и ограничения рекомендаций 0.23."""

import json
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import pytest

from tools import train_neural as training
from verdict import analysis as ai
from verdict import neural as nn
from verdict import neural_weights
from verdict.catalog import Catalog


@pytest.fixture(scope="module")
def database():
    return Catalog(Path("assets"))


@pytest.fixture(scope="module")
def dataset(database):
    return training.build_rows(database)[0]


@pytest.mark.parametrize("rotation", range(8))
def test_no_leaks(database, rotation):
    rows, manifest = training.build_rows(database, rotation)
    assert len(manifest) == 3344 + 129 + 256
    assert sum(r["count"] for r in manifest) == 134596 + 3344
    assert Counter(r["part"] for r in rows) == {"train": 36, "test": 18, "validation": 18}
    for key in ("group", "x"):
        sets = [{tuple(row[key]) for row in rows if row["part"] == p} for p in training.PARTS]
        assert not (sets[0] & sets[1] or sets[1] & sets[2] or sets[2] & sets[0])
    assert len({tuple(row["x"]) for row in rows}) == 72
    with pytest.raises(ValueError):
        training.choose_threshold(nn.load(), rows)


def test_gradient(dataset):
    weights = training.initial()
    sample = dataset[::6]
    _, g = training.gradient(weights, sample)
    for i, layer in enumerate(weights["hidden"] + weights["output"]):
        for j in (i % len(layer), -1):
            init = layer[j]
            layer[j] = init + 1e-5
            hi = training.gradient(weights, sample)[0]
            layer[j] = init - 1e-5
            lo = training.gradient(weights, sample)[0]
            layer[j] = init
            assert g[i][j] == pytest.approx((hi - lo) / 2e-5, abs=1e-7)


def test_reproduction_without_test(dataset):
    subset = [row for row in dataset if row["part"] != "test"]
    weights, history, grid = training.train(subset)
    assert history[0]["loss"] > history[-1]["loss"]
    assert (
        weights["threshold"] == max(grid, key=lambda r: (r["utility"], r["threshold"]))["threshold"]
    )
    assert training.export(weights)[1] == neural_weights.CHECKSUM
    assert training.export(weights)[0] == Path("verdict/neural_weights.py").read_text("utf8")


def test_report(dataset):
    _, metrics = training.evaluate(dataset, nn.load())
    report = training.OUT / "metrics.json"
    assert metrics == json.loads(report.read_text("utf8"))["results"]
    assert metrics["test"]["accepted"] < metrics["test"]["n"]
    assert (
        metrics["test"]["severity"]["final"]["accuracy"]
        > metrics["test"]["severity"]["baseline"]["accuracy"]
    )


@pytest.mark.parametrize("i", range(72))
def test_scenarios(i, database, dataset):
    row = dataset[i]
    adv = nn.Advisor(database)
    hit = dict(row["hit"], path="private-folder", note="private-note")
    before = hit.copy()
    tag, role = adv.profile(hit)
    assert (tag, role) == (row["tag"], row["role"])
    labels, score = nn.predict(adv.weights, row["x"])
    with patch("socket.socket", side_effect=AssertionError):
        result = adv.assess(hit)
    assert before == hit
    assert (result is not None) == training.accept(labels, score, row, adv.weights["threshold"])
    if result:
        ai.CHECK.validate(result)
        assert "private" not in repr(result)
        assert result["severity"] == nn.LEVELS[labels[1]]
        assert result["advice"] == "КАРАНТИН"
        assert result["reason"] == nn.ACTIONS[labels[2]]
        assert result["sources"] == ["База"]
        if role == "archive":
            assert "архив" in result["reason"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "Fake_Ransomware_Demo"),
        ("name", "Test.Hash.01"),
        ("kind", "MBR"),
        ("kind", "VBR"),
        ("digest", "x" * 64),
        ("method", "SHA-256"),
        ("origin", "unknown"),
        ("name", "Unlisted_PUA_Domaiq"),
        ("name", "Unlisted_Downloader_dlMarlboro"),
    ],
)
def test_unrecognized(database, dataset, field, value):
    hit = next(r["hit"] for r in dataset if r["tag"] == "Ransomware" and r["role"] == "file")
    assert nn.Advisor(database).assess({**hit, field: value}) is None


def test_binding(database, dataset):
    adv = nn.Advisor(database)
    hit = next(r["hit"] for r in dataset if r["tag"] == "IOC" and r["role"] == "file")
    assert adv.profile(hit) == ("IOC", "file")
    assert adv.profile(dict(hit, digest="0" * 64)) is None
    d = next(k for k in database.hashes if database.hashes[k].startswith("Talos.Emotet."))
    assert adv.profile(dict(hit, digest=d, name=database.hashes[d])) == ("IOC", "file")
    assert adv.profile(dict(hit, digest="0" * 64, name=database.hashes[d])) is None


@pytest.mark.parametrize(
    "defect", ["size", "nan", "infinite", "threshold", "version", "spec", "tamper", "negative"]
)
def test_corrupt(defect):
    w = nn.load()
    if defect == "size":
        w["hidden"][0].pop()
    if defect == "nan":
        w["output"][0][1] = float("nan")
    if defect == "infinite":
        w["output"][0][1] = float("inf")
    if defect == "threshold":
        w["threshold"] = 0.1
    if defect == "version":
        w["version"] = "wrong"
    if defect == "spec":
        w["spec"][0].reverse()
    if defect == "negative":
        w["hidden"][0][-1] = -65.0
    raw = json.dumps(w)
    checksum = training.digest(raw.encode())
    with pytest.raises(ValueError):
        nn.unpack(raw + " " if defect == "tamper" else raw, checksum)


def test_abstain(database, dataset):
    adv = nn.Advisor(database)
    profile = dataset[0]
    adv.weights["threshold"] = 1.0
    assert adv.assess(profile["hit"]) is None
    with pytest.raises(ValueError):
        nn.features("bad", "file")
    assert not nn.consistent("IOC", "file", "indicator", "hold")
    assert not nn.consistent("IOC", "archive", "damage", "archive")
