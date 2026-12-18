"""Проверки рекомендаций и ограничений на нейтральных данных выпуска 1.0."""

from dataclasses import asdict
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from tools.lab_depth import packed
from verdict import analysis as ai
from verdict import decoder, memory, metrics, publisher, scan
from verdict.catalog import Catalog
from verdict.samples import demo_catalog
from verdict.storage import Storage, as_html


@pytest.fixture(scope="module")
def db():
    return Catalog(Path("assets"))


@pytest.mark.parametrize(
    ("name", "issuer"),
    [
        ("SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1", "Microsoft Windows"),
        ("ESET_Sparklinggoblin_Chacha20", "AO Kaspersky Lab"),
    ],
)
def test_review_does_not_hide(db, tmp_path, monkeypatch, name, issuer):
    s = scan.Scanner(db)
    s.check("fixture.dll", None, "a" * 64, 0, signature=name)
    hit = s.result.hits[0]
    monkeypatch.setattr(publisher, "inspect", lambda *_: (publisher.CONFIRMED, issuer))
    ai.automatic(s.result, ai.Settings(), db, False, lambda: False)
    assert hit.analysis["review_first"] and hit.analysis["mode"] == ai.BUILTIN
    assert hit.name == name and hit.publisher == issuer and hit.action == "Без изменений"
    assert hit.analysis["advice"] == "КАРАНТИН"
    assert hit.advice == "Сверить подписанный файл с оригиналом"
    assert s.result.auto_analysis["signed_reviews"] == 1
    assert s.result.checked == len(s.result.hits) == 1
    if "Lockbit" in name:
        assert hit.analysis["severity"] == "высокий"
    store = Storage(tmp_path / "store")
    try:
        report = store.finish(db, "Выборочная", ["fixture.dll"], "test", s.result)
        assert store.valid() and store.read(report["id"]) == report
        output = as_html(report)
        assert hit.advice in output and "Не перемещайте" in output and name in output
    finally:
        store.close()
    saved = asdict(hit)
    monkeypatch.setattr(publisher, "inspect", lambda *_: ("Файл изменился после проверки", ""))
    response, status, signer = ai.reassess(
        saved, ai.Settings(), lambda *_: None, catalog=db, demo_session=False
    )
    assert not signer and "изменился" in status and "review_first" not in response
    assert saved == asdict(hit)


@pytest.mark.parametrize(
    ("method", "kind", "status", "signer", "action"),
    [
        ("SHA-256", "Файл", publisher.CONFIRMED, "Microsoft Windows", "Без изменений"),
        ("YARA", "Вложение", publisher.CONFIRMED, "АО", "Без изменений"),
        ("YARA", "Файл", "Подпись не подтверждена", "Microsoft Windows", "Без изменений"),
        ("YARA", "Файл", publisher.CONFIRMED, "", "Без изменений"),
        ("YARA", "Файл", publisher.CONFIRMED, "Trusted", "В карантине"),
    ],
)
def test_no_trust_by_name(monkeypatch, method, kind, status, signer, action):
    hit = {"method": method, "kind": kind, "action": action, "path": "MRT.exe"}
    answer = {"advice": "КАРАНТИН"}
    monkeypatch.setattr(publisher, "inspect", lambda *_: (status, signer))
    ai.signature_context(hit, answer)
    assert "review_first" not in answer


def test_budget_readback():
    api = Mock()
    api.GetProcessWorkingSetSizeEx.return_value = True
    assert memory.quota(api, 173, 42 * 2**20)
    handle, _, size, flags = api.SetProcessWorkingSetSizeEx.call_args.args
    assert handle.value == 173 and size == 42 * 2**20 and flags == memory.HARD_MAX
    assert len(memory.DECODER_SETS) == 5
    assert sum(memory.DECODER_SETS) + memory.WORKING_SET + 50_000_000 < memory.TOTAL_LIMIT


def test_all_limits_confirmed(tmp_path):
    p = tmp_path / "five.7z"
    item = packed("plain.txt", b"ordinary")
    for _ in range(4):
        item = packed("next.7z", item)
    p.write_bytes(item)
    with patch.object(memory, "bound_memory", wraps=memory.bound_memory) as bind:
        result = scan.Scanner(demo_catalog()).run([p])
    assert result.decoder_depth == 5 and result.decoder_runs == 5 and result.checked == 6
    assert result.decoder_quota == sum(memory.DECODER_SETS)
    assert not result.skipped and not result.decoder_unmeasured
    assert tuple(c.args[1] for c in bind.call_args_list) == memory.DECODER_SETS
    assert "244 МиБ" in " ".join(metrics.lines(asdict(result)))


def test_refuse_unbounded_decoder(tmp_path):
    p = tmp_path / "blocked.7z"
    p.write_bytes(packed("data.txt", b"safe"))
    s = scan.Scanner(demo_catalog())
    with (
        patch.object(memory, "bound_memory", return_value=False),
        patch.object(decoder.process, "ResumeThread") as start,
    ):
        r = s.run([p])
    assert r.skipped == 1 and not r.decoder_runs and not s.guard.active and not start.called
    assert "лимит рабочего набора" in r.errors[0][1]
