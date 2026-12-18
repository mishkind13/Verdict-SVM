"""Отдельные носители для проверки отказов, отчётов и измерений внутри Verdict-Lab."""

from hashlib import file_digest
from pathlib import Path

import pycdlib

from verdict.catalog import Catalog


def contents(folder, label):
    """Сформировать явный список разрешённых файлов без приватных материалов."""
    if label == "Trials10":
        names = ("Control10", "Review10", "Fault10")
        data = [folder / "corpus" / "Good" / "Text.7z"]
    elif label == "Pairs10":
        names = ("Pairs10",)
        data = []
    else:
        raise ValueError(label)
    helpers = [folder / name / "dist" / (name + ".exe") for name in names]
    assets = [
        Path("assets") / (name + ext)
        for name in ("rules.yar", "signatures.sqlite")
        for ext in ("", ".sig")
    ]
    return helpers + data + assets


def verify(folder, label):
    """Повторно сверить образ с исходными ресурсами после его создания."""
    image = pycdlib.PyCdlib()
    image.open(str(folder / (label + ".iso")))
    try:
        for path in contents(folder, label):
            with (
                image.open_file_from_iso(joliet_path="/" + path.name) as src,
                path.open("rb") as ref,
            ):
                if file_digest(src, "sha256").digest() != file_digest(ref, "sha256").digest():
                    raise ValueError(path.name)
    finally:
        image.close()


def disc(folder, label):
    """Проверить подпись базы и создать новый DVD, не заменяя предыдущие образы."""
    Catalog(Path("assets"))
    image = pycdlib.PyCdlib()
    image.new(interchange_level=3, joliet=3, vol_ident=label.upper())
    try:
        for i, path in enumerate(contents(folder, label)):
            image.add_file(str(path), iso_path=f"/FILE{i}.BIN;1", joliet_path="/" + path.name)
        with (folder / (label + ".iso")).open("xb") as target:
            image.write_fp(target)
    finally:
        image.close()
    verify(folder, label)


if __name__ == "__main__":
    for name in ("Trials10", "Pairs10"):
        disc(Path(".work/archive10"), name)
