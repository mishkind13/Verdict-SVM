"""Безопасные тексты и контрольные архивы. Только для испытаний."""

import random
import shutil
import struct
import zipfile
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zlib import crc32

import py7zr
import pycdlib

from tools.lab_archives import header

FIXTURES = Path(__file__).resolve().parents[1] / "tests/data/rarfile"
KNOWN = b"VERDICT-SVM-CHECK-01"
GOOD = (
    "rar3-solid",
    "rar3-subdirs",
    "rar5-subdirs",
    "rar5-blake",
    "rar5-crc",
    "rar5-solid",
    "seektest",
)
LIMITED = ("rar5-hpsw", "rar5-psw")


def store_rar(values):
    """Независимые несжатые записи с отдельными контрольными суммами."""
    result = b"Rar!\x1a\x07\x00" + header(0x73, 0, bytes(6))
    for title, text in values:
        name = title.encode("ascii")
        record = struct.pack(
            "<IIBIIBBHI", len(text), len(text), 2, crc32(text), 0, 20, 48, len(name), 32
        )
        result += header(0x74, 0x8000, record + name) + text
    return result + header(0x7B, 0, b"")


def seven():
    """Два текста и вложенный ZIP с отдельным учебным объектом."""
    inner = BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("last.txt", KNOWN)
    buf = BytesIO()
    with py7zr.SevenZipFile(buf, "w", filters=[{"id": py7zr.FILTER_LZMA2, "preset": 3}]) as z:
        z.writestr(b"plain text from the laboratory\n" * 120, "group/sample.txt")
        z.writestr(b"", "group/empty.txt")
        z.writestr(inner.getvalue(), "group/inside.zip")
    return buf.getvalue()


def bad_solid():
    """Изменить CRC32 второго текста, пересчитать только CRC заголовка RAR3."""
    data = bytearray((FIXTURES / "rar3-solid.rar").read_bytes())
    if (
        sha256(data).hexdigest()
        != "0944932546b994f282cdb3ac724112c312d406b4c1aecfe1eaf9e734e8f96aa2"
    ):
        raise ValueError("Изменился контрольный RAR3")
    offset = 156
    data[offset + 16] ^= 1
    struct.pack_into("<H", data, offset, crc32(data[offset + 2 : 200]) & 0xFFFF)
    return bytes(data)


def samples(folder):
    """Сформировать две независимые группы для проверки оператором."""
    good = folder / "Good"
    limits = folder / "Limits"
    good.mkdir()
    limits.mkdir()
    for line in (FIXTURES / "SOURCE.txt").read_text().splitlines()[4:]:
        digest, name = line.split("  ")
        if sha256((FIXTURES / name).read_bytes()).hexdigest() != digest:
            raise ValueError(name)
    for group, names in ((good, GOOD), (limits, LIMITED)):
        for name in names:
            shutil.copyfile(FIXTURES / (name + ".rar"), group / (name + ".rar"))
    (limits / "BadSolid.rar").write_bytes(bad_solid())
    data = seven()
    (good / "Text.7z").write_bytes(data)
    (good / "Inside.rar").write_bytes(store_rar([("nested.7z", data)]))
    damaged = bytearray(data)
    damaged[-1] ^= 1
    (limits / "Header.7z").write_bytes(damaged)
    crc = store_rar([("one.txt", b"ordinary"), ("bad.txt", b"second text"), ("last.txt", KNOWN)])
    (limits / "Partial.rar").write_bytes(crc.replace(b"second text", b"second Text"))
    (limits / "Empty.zip").write_bytes(b"")
    return good, limits


def codec_samples(root):
    """Отдельный набор 7z. Тексты и несжимаемые данные не содержат программ."""
    group = root / "Seven"
    group.mkdir()
    for name in ("COPY", "LZMA", "LZMA2", "BZIP2", "DEFLATE"):
        with py7zr.SevenZipFile(
            group / (name + ".7z"), "w", filters=[{"id": getattr(py7zr, "FILTER_" + name)}]
        ) as z:
            z.writestr(random.Random(53).randbytes(180000), "группа/данные.bin")
            z.writestr(b"", "empty.txt")
            z.writestr(KNOWN, "последний.txt")
    with py7zr.SevenZipFile(group / "Nested.7z", "w") as z:
        z.writestr(seven(), "text.7z")
        z.writestr(KNOWN, "after.txt")
    return group


def disc():
    """Отдельный DVD с тестами и лицензией источника данных."""
    root = Path(".work/archive10/corpus")
    root.mkdir(exist_ok=False)
    groups = (*samples(root), codec_samples(root))
    out = root.parent / "Archives10.iso"
    if out.exists():
        raise FileExistsError(out)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="ARCHIVES10")
    files = {}
    for i, group in enumerate(groups):
        iso.add_directory(iso_path=f"/GROUP{i}", joliet_path="/" + group.name)
        for j, p in enumerate(sorted(group.iterdir())):
            name = "/" + group.name + "/" + p.name
            files[name] = p
            iso.add_file(str(p), iso_path=f"/GROUP{i}/FILE{j}.BIN;1", joliet_path=name)
    for n in ("LICENSE", "SOURCE"):
        p = FIXTURES / (n + ".txt")
        files["/" + p.name] = p
        iso.add_file(str(p), iso_path="/" + n + ".TXT;1", joliet_path="/" + p.name)
    iso.write(str(out))
    iso.close()
    reader = pycdlib.PyCdlib()
    reader.open(str(out))
    manifest = []
    for name, p in files.items():
        with reader.open_file_from_iso(joliet_path=name) as f:
            if f.read() != p.read_bytes():
                raise ValueError(name)
            manifest.append(sha256(p.read_bytes()).hexdigest() + "  " + name)
    reader.close()
    (root.parent / "corpus.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")


if __name__ == "__main__":
    disc()
