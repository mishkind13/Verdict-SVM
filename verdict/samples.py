"""Нейтральные демонстрационные объекты, без кода и антивирусных тестовых строк EICAR."""

import secrets
import zipfile
from pathlib import Path


def examples(base: Path):
    """Создать отдельный каталог текстов и ZIP для проверки двух способов обнаружения."""
    root = base / ("Опыт-" + secrets.token_hex(4))
    root.mkdir(parents=True)
    (root / "Заметки.txt").write_text("Образец обычного текста.", encoding="utf8")
    (root / "Контроль.txt").write_bytes(b"VERDICT-SVM-CHECK-01")
    (root / "Маркер.txt").write_bytes(b"hello VERDICT-SVM-LAB-MARKER-02 end")
    with zipfile.ZipFile(root / "Вложения.zip", "x") as archive:
        archive.writestr("folder/test.txt", b"VERDICT-SVM-CHECK-01")
        archive.writestr("folder/readme.txt", b"read me")
    return root


def sectors(base):
    """Записать три искусственных 512-байтовых образа для испытаний."""
    for name, data in [
        ("Reference", bytes(510)),
        ("Marker", b"LAB" + bytes(507)),
        ("Broken", bytes(510)),
    ]:
        (base / (name + ".img")).write_bytes(data + (bytes(2) if name == "Broken" else b"\x55\xaa"))


def demo_catalog():
    """Искусственные сигнатуры существуют только в памяти для учебного режима."""
    from hashlib import sha256
    from types import SimpleNamespace

    import yara

    return SimpleNamespace(
        version="DEMO",
        created="контрольный набор",
        age=0,
        hashes={sha256(b"VERDICT-SVM-CHECK-01").hexdigest(): "Test.Hash.01"},
        rules=yara.compile(
            source='rule Test_Verdict_Marker { strings: $a = "VERDICT-SVM-LAB-MARKER-02" ascii wide condition: $a }'
        ),
        boot={sha256(b"LAB" + bytes(443)).hexdigest(): "Test.Boot.01"},
        refs={sha256(bytes(446)).hexdigest(): "Учебный эталон"},
        count=1,
        sources={},
    )
