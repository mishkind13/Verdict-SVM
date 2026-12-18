"""Граничные размеры 7z, глубина и восстановление после ошибки без вредоносных объектов."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

import py7zr
import pycdlib

from tools.lab_containers import KNOWN


def packed(name, data, method=py7zr.FILTER_COPY):
    """Один обычный файл в архиве с заданным методом сжатия."""
    buffer = BytesIO()
    with py7zr.SevenZipFile(buffer, "w", filters=[{"id": method}]) as archive:
        archive.writestr(data, name)
    return buffer.getvalue()


def samples(folder):
    """Глубина пять и шесть, сжатие текста, CRC32 и два граничных размера."""
    body = packed("last.txt", KNOWN)
    for _ in range(4):
        body = packed("inner.7z", body)
    (folder / "Five.7z").write_bytes(body)
    (folder / "Six.7z").write_bytes(packed("deeper.7z", body))
    (folder / "Ratio.7z").write_bytes(packed("ordinary.txt", b"sample" * 32768, py7zr.FILTER_LZMA2))
    broken = packed("wrong.txt", KNOWN)
    assert broken.count(KNOWN) == 1
    (folder / "Wrong.7z").write_bytes(broken.replace(KNOWN, b"x" * len(KNOWN)))
    for index, name in enumerate(("Exact", "Over")):
        size = 32 * 1024**2 + index
        text = b"0" * (size - len(KNOWN)) + KNOWN
        (folder / (name + ".7z")).write_bytes(packed("ordinary.txt", text))


def disc():
    """Выпустить отдельный образ с проверкой содержимого после записи."""
    base = Path(".work/archive10")
    out = base / "Depth10.iso"
    if out.exists():
        raise FileExistsError(out)
    with TemporaryDirectory(dir=base) as folder:
        root = Path(folder)
        samples(root)
        paths = sorted(root.iterdir())
        image = pycdlib.PyCdlib()
        image.new(interchange_level=3, joliet=3, vol_ident="DEPTH10")
        for i, p in enumerate(paths):
            image.add_file(str(p), iso_path=f"/DATA{i}.BIN;1", joliet_path="/" + p.name)
        image.write(str(out))
        image.close()
        check = pycdlib.PyCdlib()
        check.open(str(out))
        lines = []
        for p in paths:
            with check.open_file_from_iso(joliet_path="/" + p.name) as f:
                data = f.read()
                if data != p.read_bytes():
                    raise ValueError(p.name)
                lines.append(sha256(data).hexdigest() + "  " + p.name)
        check.close()
        (base / "depth.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    disc()
