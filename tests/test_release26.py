"""Проверки разбора совпадений на нейтральных данных выпуска 0.26."""

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from PySide6.QtWidgets import QApplication, QTabWidget

from verdict import analysis, review
from verdict.catalog import Catalog
from verdict.report_view import ResultsDialog
from verdict.scan import Result, Scanner
from verdict.storage import Storage, as_html


@pytest.fixture(scope="module")
def db():
    return Catalog(Path("assets"))


@pytest.mark.parametrize(
    "filename", ["assets/rules.yar", "assets/Update.vdb", "tools/data/forge.yar"]
)
def test_reference_and_change(db, tmp_path, filename):
    f = tmp_path / "renamed.bin"
    data = Path(filename).read_bytes()
    f.write_bytes(data)
    r = Scanner(db).run([f], trace_files=True)
    assert r.checked == r.yara_files == r.info_count == 1 and not r.skipped and not r.hits
    assert "Эталон" in r.file_checks[0]["status"]
    names = r.infos[0]["rules"]
    assert len(names) > 100 and "ESET_Kobalos_Ssh_Credential_Stealer" in names
    scanner = Scanner(db)
    scanner.check("same.bin", None, sha256(data).hexdigest(), 0, signature=(*names, "Additional"))
    assert scanner.result.hits[0].rules[-1] == "Additional" and not scanner.result.infos
    f.write_bytes(data + b"\n")
    r = Scanner(db).run([f])
    assert len(r.hits) == 1 and len(r.hits[0].rules) > 1 and r.info_count == 0


def test_archive_report_and_tabs(db, tmp_path):
    z = tmp_path / "test.zip"
    with ZipFile(z, "w", compression=ZIP_DEFLATED) as a:
        a.write("assets/rules.yar", "rules&test.txt")
        a.writestr("Notes.txt.ps1", b"# Comment only.")
    r = Scanner(db).run([z])
    assert r.checked == 3 and r.info_count == r.review_count == 1 and not r.hits
    assert r.info_kinds == {"reference": 1} and r.review_kinds == {"double_script": 1}
    store = Storage(tmp_path / "data")
    try:
        report = store.finish(db, "Выборочная", [z], "test", r)
        assert store.valid() and store.read(report["id"]) == report
        html = as_html(report)
        assert "Справочно" in html and "rules&amp;test" in html and "rules&test" not in html
        assert r.infos[0]["rules"][-1] in html
    finally:
        store.close()
    app = QApplication.instance() or QApplication([])
    dlg = ResultsDialog(None, asdict(r))
    tabs = dlg.findChild(QTabWidget)
    assert tabs.tabText(2) == "Справочно · 1"
    page = tabs.widget(2)
    page.query.setText("SVM-06")
    assert "rules&test.txt" in page.text.toPlainText()
    dlg.close()
    app.processEvents()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Win32_PUA_Domaiq", "нежелательной"),
        ("SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1", "LockBit"),
        ("ESET_Sparklinggoblin_Chacha20", "ChaCha20"),
        ("DITEKSHEN_MALWARE_Win_Fatduke", "FatDuke"),
        ("DITEKSHEN_MALWARE_Win_Agentteslav3", "Agent Tesla"),
        ("ESET_Kobalos_Ssh_Credential_Stealer", "Kobalos"),
    ],
)
def test_rule_explanation(db, name, expected):
    scanner = Scanner(db)
    scanner.check("neutral", None, "a" * 64, 0, signature=name)
    hit = asdict(scanner.result.hits[0])
    assert expected in hit["note"] and hit["advice"] == "Проверить происхождение"
    assert hit["action"] == "Без изменений"
    assert "не запускался" in analysis.summary(hit["analysis"])
    answer = analysis.analyze(hit, analysis.Settings(), lambda *_: None, catalog=db)
    assert not answer["fallback"] and answer["mode"] == analysis.BUILTIN
    assert answer["advice"] == "КАРАНТИН" and len(answer["description"]) <= 600


def test_priority(db):
    scanner = Scanner(db)
    scanner.check("neutral", None, "a" * 64, 0, signature=("Win32_PUA_Domaiq", "Second"))
    hit = scanner.result.hits[0]
    assert hit.name == "Second" and hit.rules == ["Win32_PUA_Domaiq", "Second"]
    digest = next(iter(db.hashes))
    scanner.check("neutral", None, digest, 0, signature="Other")
    assert scanner.result.hits[-1].method == "SHA-256"


def test_risktool(tmp_path, db):
    # Минимальный заголовок без выполняемого содержимого.
    data = bytearray(256)
    data[:2] = b"MZ"
    data[60] = 64
    data[64:66] = b"PE"
    data[70] = 1
    data[84] = 96
    data[88:90] = b"\x0b\x02"
    p = tmp_path / "WinDivert64.SYS"
    assert not review.reason(str(p), b"plain text")
    assert not review.reason("Other.sys", data)
    p.write_bytes(data)
    z = tmp_path / "review.zip"
    with ZipFile(z, "w") as a:
        a.writestr("bin/WinDivert32.sys", data)
        a.writestr("WinDivert64.sys", data)
    r = Scanner(db).run([p, z])
    assert r.review_kinds == {"windivert": 3} and not r.hits and not r.infos
    assert "двойного назначения" in r.reviews[0]["reason"]


def link(target, wide=True, flags=2):
    # Фрагмент LinkInfo в памяти. Не исполняется и не сохраняется.
    data = bytearray(review.SHORTCUT + bytes(56))
    data[20:24] = flags.to_bytes(4, "little")
    header = 36 if wide else 28
    block = bytearray(header)
    block[4] = header
    block[8] = 1
    block[28 if wide else 16] = header
    block.extend((target + "\0").encode("utf-16le" if wide else "ascii"))
    block[:4] = len(block).to_bytes(4, "little")
    return bytes(data + block)


@pytest.mark.parametrize("wide", [True, False])
def test_recent(monkeypatch, wide):
    monkeypatch.setenv("APPDATA", r"C:\Profile")
    path = r"C:\Profile\Microsoft\Windows\Recent\Test.pdf.lnk"
    target = r"C:\Documents\Test.pdf"
    data = link(target, wide)
    r = Result()
    review.inspect(r, path, data, "c" * 64)
    assert r.info_kinds == {"recent": 1} and not r.review_count
    review.inspect(r, path, data, "c" * 64, member=True)
    for invalid in [
        link(target, wide, 34),
        link(target + ".exe", wide),
        link(r"\\host\Test.pdf", wide),
        data[:-1],
        link(target, wide, 3),
    ]:
        review.inspect(r, path, invalid, "c" * 64)
    review.inspect(r, "Test.pdf.lnk", data, "c" * 64)
    assert r.review_count == 7 and r.info_count == 1


def test_info_limit(monkeypatch):
    monkeypatch.setattr(review, "MAX_ROWS", 1)
    r = Result()
    for _ in range(2):
        review.record(r, "a", "a" * 64, "recent", "Sample", info=True)
    review.inspect(r, "test.txt.ps1", b"", "f" * 64)
    assert len(r.reviews) == len(r.infos) == 1 and r.info_count == 2
