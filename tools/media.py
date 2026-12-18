"""Оптический диск для передачи комплекта гостевой Windows в одну сторону."""

import hashlib
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pycdlib

from verdict.samples import examples, sectors


def archive_exercise(path):
    """Безопасный ZIP64 с BZIP2, LZMA и Deflate в одном каталоге."""
    with patch.object(zipfile, "ZIP64_LIMIT", 32), zipfile.ZipFile(path, "x") as archive:
        archive.writestr("first.txt", b"first ordinary sample" * 3, zipfile.ZIP_BZIP2)
        archive.writestr("middle.txt", b"plain data", zipfile.ZIP_LZMA)
        archive.writestr("last.txt", b"VERDICT-SVM-CHECK-01", zipfile.ZIP_DEFLATED)


def damaged_exercise(path):
    """Три контрольных текста, у средней записи намеренно неверная CRC32."""
    with zipfile.ZipFile(path, "x", zipfile.ZIP_LZMA) as archive:
        for name in ("before", "damaged", "after"):
            archive.writestr(name + ".txt", "Text " + name)
    data = bytearray(path.read_bytes())
    marker = b"PK\x01\x02"
    second = data.index(marker, data.index(marker) + 4)
    data[second + 16] ^= 1
    path.write_bytes(data)


def large_exercise(path):
    """ZIP крупнее 16 МиБ с 4 501 записью и последним учебным текстом."""
    with zipfile.ZipFile(path, "x") as archive:
        with archive.open("text.txt", "w") as stream:
            for _ in range(18):
                stream.write(b"0123456789ABCDEF" * 65536)
        for i in range(4499):
            archive.writestr(f"items/{i:05d}.txt", b"sample")
        archive.writestr("last.txt", b"VERDICT-SVM-CHECK-01", zipfile.ZIP_DEFLATED)


def review_exercise(path):
    """Только текст и комментарий в архиве. Пример для проверки имён без запуска."""
    with zipfile.ZipFile(path, "x") as archive:
        archive.writestr("Notes.txt", b"Neutral text")
        archive.writestr("Notes.txt.ps1", b"# Comment only. No commands.")


def live_exercise(path):
    """Текст правил с комментарием для тестового совпадения и уникальные строки для обхода."""
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        archive.writestr(
            "Rules-copy.txt", Path("assets/rules.yar").read_bytes() + b"\n// UI fixture\n"
        )
        for i in range(7500):
            value = hashlib.shake_128(str(i).encode()).hexdigest(3800)
            archive.writestr(f"text/{i:04d}.txt", value)
        for i in range(500):
            archive.writestr(f"copies/{i:04d}.txt", value)


def media():
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="VERDICT_100")
    iso.add_directory(iso_path="/VERDICT", joliet_path="/Verdict100")
    out = Path("Стенд/Verdict-Lab/Verdict100-AI-x64.iso")
    if out.exists():
        raise FileExistsError("Для новой версии выберите свободное имя образа DVD.")
    out.parent.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(dir=".work") as folder:
        root = Path(folder)
        samples = examples(root)
        sectors(samples)
        archive_exercise(samples / "Mixed64.zip")
        damaged_exercise(samples / "Damaged.zip")
        large_exercise(samples / "Big.zip")
        review_exercise(samples / "Review.zip")
        live_exercise(samples / "Live.zip")
        from tools.lab_depth import packed

        data = packed("sample.txt", b"Safe archive depth test")
        for _ in range(4):
            data = packed("inner.7z", data)
        (samples / "Five.7z").write_bytes(data)
        (samples / "Large.txt").write_bytes(b"0123456789ABCDEF" * (18 * 65536))
        iso.add_directory(iso_path="/VERDICT/SAMPLES", joliet_path="/Verdict100/Samples")
        files = {}
        for f in Path("Сборка/1.0-AI/Verdict100").iterdir():
            if f.name in [
                "Verdict.exe",
                "Verdict.exe.sig",
                "Notices.txt",
                "rules.yar",
                "rules.yar.sig",
                "signatures.sqlite",
                "signatures.sqlite.sig",
            ]:
                files["/Verdict100/" + f.name] = f
        if len(files) != 7:
            raise RuntimeError("Комплект неполный.")
        files["/Verdict100/Update.vdb"] = Path("Сборка/1.0-AI/Update.vdb")
        for f in samples.iterdir():
            files["/Verdict100/Samples/" + f.name] = f
        for i, (name, path) in enumerate(files.items()):
            prefix = "/VERDICT/SAMPLES" if "/Samples/" in name else "/VERDICT"
            iso.add_file(str(path), iso_path=prefix + f"/DATA{i}.BIN;1", joliet_path=name)
        iso.write(str(out))
        iso.close()
        check = pycdlib.PyCdlib()
        check.open(str(out))
        for name, path in files.items():
            with check.open_file_from_iso(joliet_path=name) as f:
                if hashlib.sha256(f.read()).digest() != hashlib.sha256(path.read_bytes()).digest():
                    raise RuntimeError(name)
        check.close()
        print("Сверено файлов на ISO:", len(files))


if __name__ == "__main__":
    media()
