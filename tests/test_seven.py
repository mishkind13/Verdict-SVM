"""Проверка резервного чтения 7z в памяти на искусственных текстах."""

from io import BytesIO
from types import SimpleNamespace
from unittest.mock import patch

import py7zr
import pytest

from tools.lab_containers import KNOWN, seven
from verdict import containers
from verdict.decoder import CHUNK
from verdict.seven import entries, pieces


def make(content=KNOWN, method=py7zr.FILTER_COPY, password=None):
    data = BytesIO()
    with py7zr.SevenZipFile(
        data, "w", filters=None if password else [{"id": method}], password=password
    ) as z:
        z.writestr(content, "sample.txt")
    return data.getvalue()


def collect(data, count=10):
    return [(n, s, b"".join(parts)) for n, s, parts in entries(data, count, lambda: False)]


def test_seven_fallback(tmp_path):
    with patch.object(containers.win32api, "GetSystemDirectory", return_value=str(tmp_path)):
        stream = containers.native(seven(), "7zip", 10, lambda: False)
        data = [(n, s, len(b"".join(parts))) for n, s, parts in stream]
    assert data == [
        ("group/sample.txt", 3720, 3720),
        ("group/empty.txt", 0, 0),
        ("group/inside.zip", 136, 136),
    ]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("method", [py7zr.FILTER_COPY, py7zr.FILTER_LZMA2])
@pytest.mark.parametrize("size", [20, 65536, 65537, 200000])
def test_chunks(method, size):
    source = (bytes(range(256)) * ((size + 255) // 256))[:size]
    result = []
    for _, length, blocks in entries(make(source, method), 1, lambda: False):
        assert length == size
        result.extend(blocks)
    assert b"".join(result) == source
    assert max(map(len, result)) <= CHUNK


def test_bad_crc():
    data = make().replace(KNOWN, bytes(len(KNOWN)))
    with pytest.raises(ValueError, match="CRC32"):
        collect(data)


def test_too_many():
    with pytest.raises(ValueError, match="число"):
        collect(seven(), 2)


def test_cancel_before_output():
    assert not list(entries(seven(), 10, lambda: True))


def test_unsupported():
    with pytest.raises(ValueError, match="требует"):
        collect(make(method=py7zr.FILTER_BZIP2))


def test_encrypted():
    with pytest.raises(ValueError, match="Зашифр"):
        collect(make(password="lab-7z-sample"))


@pytest.mark.parametrize("returned", [b"", bytes(6)])
def test_bad_size(returned):
    dec = SimpleNamespace(decompress=lambda *_: returned)
    with pytest.raises(ValueError, match="граница"):
        list(pieces(BytesIO(b"x"), dec, SimpleNamespace(uncompressed=5), 1))
