"""Автономные проверки SVM-06 без получения исполняемых образцов."""

import json
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

import pytest

from tools.ember_feed import select
from tools.forge_feed import eligible
from verdict import analysis as ai
from verdict.catalog import MAX_SIZE, Catalog, add_ember
from verdict.scan import Scanner


@pytest.fixture(scope="module")
def db():
    return Catalog(Path("assets"))


@pytest.mark.parametrize("blob", [b"", b"x", bytes(64), b"b" * 32 + b"a" * 32])
def test_bad_index(blob):
    with pytest.raises(ValueError):
        add_ember(blob, {}, {})


def test_duplicate():
    with pytest.raises(ValueError):
        add_ember(bytes(32), {bytes(32).hex(): "original"}, {})


def test_label_policy():
    def row(key, label, ratio):
        return json.dumps(
            {"file_type": "Win32", "label": label, "sha256": key * 64, "detection_ratio": ratio}
        )

    assert select(
        [
            row("a", 1, "30/60"),
            row("b", 1, "29/50"),
            row("c", 1, "30/61"),
            row("d", 1, "40/60"),
            row("d", 0, "0/60"),
            row("e", 0, "40/60"),
        ]
    ) == ["a" * 64]


def test_extension(db):
    n = 0
    for rule in db.rules:
        if rule.meta.get("source") == "ReversingLabs":
            continue
        n += 1
        assert eligible(rule.identifier)
        assert db.rule_authors[rule.identifier] == rule.meta["author"]
        assert rule.meta["source_url"].startswith("https://")
    assert n == 3057


def test_context(db):
    digest = next(d for d, v in db.hashes.items() if v.startswith("EMBER."))
    scanner = Scanner(db)
    scanner.check("control", None, digest, 0)
    example = scanner.result.hits[0]
    assert example.method == "SHA-256" and "EMBER2024" in example.source
    name = next(k for k in db.rule_authors if k.startswith("SEKOIA_"))
    scanner.check("control", None, sha256(b"neutral").hexdigest(), 0, signature=name)
    hit = scanner.result.hits[-1]
    assert hit.method == "YARA" and db.rule_authors[name] in hit.source
    assert "ReversingLabs" not in hit.note
    result = ai.analyze(asdict(hit), ai.Settings(), lambda *_: None, catalog=db)
    assert not result["fallback"] and result["mode"] == ai.BUILTIN
    assert result["profile"] == "Signal" and result["limited"]


def test_roundtrip(db):
    data = Path("assets/Update.vdb").read_bytes()
    assert data[64:68] == b"VDB3" and len(data) < MAX_SIZE
    copy = Catalog.unpack(data)
    assert copy.hashes == db.hashes and copy.rule_authors == db.rule_authors
    assert copy.version == "SVM-06"
    assert db.count == len(db.rule_authors) == 3344


def test_size_boundary():
    for payload in [b"", bytes(72), bytes(MAX_SIZE + 1)]:
        with pytest.raises(ValueError):
            Catalog.unpack(payload)


def test_preserve_original(db):
    legacy = json.loads(Path("tools/data/indicators.json").read_text("utf8"))
    assert len(legacy) == 7093
    assert all(db.sources[d] == source for d, source in legacy.items())
    assert len([r for r in db.rules if r.meta.get("source") == "ReversingLabs"]) == 287
    assert not db.rules.match(data=b"plain educational text", timeout=3)
