"""Регрессии параллельного обхода, каталогов ZIP64 и изоляции ошибок вложений."""

import ast
import os
import struct
import threading
import zipfile
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import pytest

from tools.media import archive_exercise
from verdict import metrics, scan
from verdict.samples import demo_catalog

TEXT = b"VERDICT-SVM-CHECK-01"
MARK = b"ordinary VERDICT-SVM-LAB-MARKER-02 message"


def test_docs():
    """Описание каждого модуля, класса и функции основной поставки обязательно."""
    for source in [Path("Verdict.pyw"), *Path("verdict").glob("*.py")]:
        tree = ast.parse(source.read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                assert ast.get_docstring(node), (source, getattr(node, "lineno", 0))


def test_mixed64(tmp_path):
    """После проверки LZMA должен сохраниться вердикт по следующему элементу."""
    p = tmp_path / "Mixed64.zip"
    archive_exercise(p)
    assert b"PK\x06\x06" in p.read_bytes()
    r = scan.Scanner(demo_catalog()).run([p])
    assert (r.checked, r.members_checked, r.skipped) == (4, 3, 0)
    assert r.hits[0].path.endswith("last.txt")
    assert r.member_methods == {"BZIP2": 1, "LZMA": 1, "Deflate": 1}


@pytest.mark.parametrize("index", [0, 1, 2, 3])
def test_bad_directory64(tmp_path, index):
    """Не передавать некорректные границы каталогов в стандартный парсер."""
    p = tmp_path / "part.zip"
    archive_exercise(p)
    data = bytearray(p.read_bytes())
    pos = data.rindex(b"PK\x06\x06")
    offset, value = [(pos + 4, 43), (pos + 32, 5000), (pos + 40, 1000000), (pos + 64, pos + 300)][
        index
    ]
    struct.pack_into("<Q", data, offset, value)
    with pytest.raises(ValueError):
        scan.zip_directory(data)


@pytest.mark.parametrize("format_id", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2])
def test_middle_corrupt(tmp_path, format_id):
    """Нарушение CRC одной записи не отменяет проверку остальных."""
    p = tmp_path / "corrupt.zip"
    with zipfile.ZipFile(p, "x", format_id) as z:
        z.writestr("a.txt", TEXT)
        z.writestr("b.txt", os.urandom(135000))
        z.writestr("c.txt", MARK)
    data = bytearray(p.read_bytes())
    second = data.index(b"PK\x01\x02", data.index(b"PK\x01\x02") + 4)
    data[second + 16] ^= 1
    p.write_bytes(data)
    r = scan.Scanner(demo_catalog()).run([p])
    # В ZIP_STORED текст маркера виден YARA и внутри внешнего файла.
    assert len(r.hits) == 2 + int(format_id == zipfile.ZIP_STORED)
    assert [h.method for h in r.hits if h.kind == "Вложение"] == ["SHA-256", "YARA"]
    assert r.members_checked == 2
    assert r.skipped == 1 and r.errors[0][0].endswith("b.txt")


def test_bzip_boundary(tmp_path):
    """Проверить несколько порций сжатых данных, небезопасное имя и высокий коэффициент."""
    p = tmp_path / "multi.zip"
    with zipfile.ZipFile(p, "x", zipfile.ZIP_BZIP2) as z:
        z.writestr("../out", TEXT)
        z.writestr("large", bytes(150000))
        z.writestr("marker", os.urandom(250000) + MARK)
    r = scan.Scanner(demo_catalog()).run([p])
    assert len(r.hits) == 1 and r.hits[0].method == "YARA" and r.skipped == 2
    assert not (tmp_path / "out").exists()


def test_clock_union():
    """Пересечение двух чтений учитывается один раз, включая ошибку."""
    c = scan.ReadClock()
    with patch("verdict.scan.time.perf_counter", side_effect=[1.0, 2.0, 4.0, 5.0, 8.0, 9.0]):
        with c.measure(), c.measure():
            assert c.active == 2
        with pytest.raises(OSError), c.measure():
            raise OSError()
    assert c.total == 5 and c.worker_seconds == 7 and c.active == 0


def test_workers(tmp_path, monkeypatch):
    """Воспроизвести тот же набор шестью и одним рабочим потоком."""
    files = []
    for i in range(90):
        p = tmp_path / str(i)
        p.write_bytes((TEXT, MARK, b"example")[i % 3])
        files.append(p)
    large = tmp_path / "large"
    large.write_bytes(bytes(scan.PARALLEL_LIMIT) + MARK)
    files.extend([large, tmp_path / "missing"])
    db = demo_catalog()

    def once(n):
        monkeypatch.setattr(scan, "READERS", n)
        scanner = scan.Scanner(db, exclude=[files[0]], hashes=[sha256(b"example").hexdigest()])
        scanner.origins[files[1]] = "Автозагрузка"
        result = scanner.run(files)
        metrics.finish(result, 0)
        assert result.hash_mbps > 0 and result.hash_seconds <= result.hash_worker_seconds + 1e-6
        return result

    a, b = once(6), once(1)
    assert a.hits == b.hits and len(a.hits) == 60 and a.hits[-1].origin == "Автозагрузка"
    assert sorted(a.errors) == sorted(b.errors) and a.files_hashed == b.files_hashed == 90
    assert a.hashed_bytes == b.hashed_bytes and a.yara_files == b.yara_files == 31
    assert a.skipped == b.skipped == 32


def test_abort_pending(tmp_path, monkeypatch):
    """Дождаться завершения работников и не принимать данные после отмены."""
    cancel = threading.Event()
    s = scan.Scanner(demo_catalog(), cancel=cancel.is_set)

    def stop(path, info):
        cancel.set()

    monkeypatch.setattr(s, "read_file", stop)
    p = tmp_path / "first"
    p.write_bytes(TEXT)
    r = s.run([p] * 200)
    assert r.stopped and not r.hits and s.clock.active == 0
    assert not any(t.name.startswith("VerdictRead") for t in threading.enumerate())
