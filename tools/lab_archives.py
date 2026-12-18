"""Отдельный DVD с двумя учебными архивами для системного декодера Windows."""

import struct
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zlib import crc32

import py7zr
import pycdlib


def header(kind, flags, contents):
    """Заголовок записи RAR с контрольной суммой."""
    h = struct.pack("<BHH", kind, flags, len(contents) + 7) + contents
    return struct.pack("<H", crc32(h) & 65535) + h


def samples(root):
    """Один и тот же текст размером 18 МиБ без сжатия в 7z и RAR."""
    text = b"0123456789ABCDEF" * (18 * 65536)
    name = b"ordinary.txt"
    rar = root / "Wide.rar"
    seven = root / "Wide.7z"
    main = header(0x73, 0, bytes(6))
    entry = header(
        0x74,
        0x8000,
        struct.pack("<IIBIIBBHI", len(text), len(text), 2, crc32(text), 0, 20, 48, len(name), 32)
        + name,
    )
    rar.write_bytes(b"Rar!\x1a\x07\x00" + main + entry + text + header(0x7B, 0, b""))
    with py7zr.SevenZipFile(seven, "x", filters=[{"id": py7zr.FILTER_COPY}]) as archive:
        archive.writestr(text, name.decode("ascii"))
    return [seven, rar]


def disc():
    """Проверить побайтовое соответствие образа исходным учебным архивам."""
    out = Path(".work/archives07/Archives07.iso")
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        raise FileExistsError(out)
    with TemporaryDirectory(dir=".work") as d:
        files = samples(Path(d))
        iso = pycdlib.PyCdlib()
        iso.new(interchange_level=3, joliet=3, vol_ident="ARCHIVES07")
        for i, p in enumerate(files):
            iso.add_file(str(p), iso_path=f"/DATA{i}.BIN;1", joliet_path="/" + p.name)
        iso.write(str(out))
        iso.close()
        check = pycdlib.PyCdlib()
        check.open(str(out))
        for p in files:
            with check.open_file_from_iso(joliet_path="/" + p.name) as f:
                if sha256(f.read()).digest() != sha256(p.read_bytes()).digest():
                    raise ValueError(p.name)
        check.close()


if __name__ == "__main__":
    disc()
