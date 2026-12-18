"""Подписи проверяются до интерпретации данных SQLite и YARA."""

import os
import sqlite3
import stat
import sys
import tempfile
from datetime import date
from hashlib import file_digest, sha256
from pathlib import Path

import yara
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .trust import PUBLIC

MAX_SIZE = 16 * 1024**2


def bounded(path, limit=MAX_SIZE):
    """Прочитать ресурс с верхней границей размера."""
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Превышен размер файла базы.")
    return data


def verify_files(root: Path, frozen: bool):
    """Проверить подписи поставляемых файлов до использования содержимого."""
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC))
    if frozen:
        with open(sys.executable, "rb") as exe:
            key.verify(bounded(root / "Verdict.exe.sig", 256), file_digest(exe, "sha256").digest())
    assets = []
    for name in ("signatures.sqlite", "rules.yar"):
        data = bounded(root / name)
        key.verify(bounded(root / (name + ".sig"), 256), sha256(data).digest())
        assets.append(data)
    return assets


def add_ember(payload, hashes, sources):
    """Раскрыть упорядоченный блок SHA-256, не допуская коллизий с основным каталогом."""
    if not payload or len(payload) % 32 or len(payload) > 180000 * 32:
        raise ValueError("Некорректный блок EMBER.")
    previous = b""
    for offset in range(0, len(payload), 32):
        item = payload[offset : offset + 32]
        key = item.hex()
        if item <= previous or key in hashes:
            raise ValueError("Нарушена уникальность SHA-256.")
        hashes[key] = "EMBER.Win32." + key[:16]
        sources[key] = "EMBER2024 · Win32"
        previous = item


class Catalog:
    """Неизменяемый для проверки снимок подписанных сигнатур."""

    def __init__(self, root, frozen=False):
        """Открыть согласованный комплект с проверкой EXE для упакованной версии."""
        self.load(*verify_files(root, frozen))

    def load(self, db, rules):
        """Загрузить SQLite в память и скомпилировать правила без внешних включений."""
        con = sqlite3.connect(":memory:")
        try:
            con.deserialize(db)
            con.execute("PRAGMA trusted_schema=OFF")
            self.version, self.created, self.revision, checksum = con.execute(
                "SELECT * FROM info"
            ).fetchone()
            if sha256(rules).hexdigest() != checksum or self.age < 0:
                raise ValueError("Несогласованный комплект баз.")
            self.hashes = dict(con.execute("SELECT digest,name FROM hashes"))
            self.sources = dict(con.execute("SELECT digest,source FROM hashes"))
            if con.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ember'"
            ).fetchone():
                [(packed,)] = con.execute("SELECT digests FROM ember")
                add_ember(packed, self.hashes, self.sources)
            elif self.version == "SVM-06":
                raise ValueError("Не найден блок EMBER.")
            self.boot = dict(con.execute("SELECT digest, name FROM boot"))
            self.refs = dict(con.execute("SELECT digest, name FROM reference"))
            source = con.execute("SELECT source FROM sector_rules").fetchone()[0]
            self.sector_rules = yara.compile(source=source, includes=False, error_on_warning=True)
            self.sector_count = len(list(self.sector_rules))
        finally:
            con.close()
        self.rules = yara.compile(source=rules.decode(), includes=False, error_on_warning=True)
        self.rule_authors = {
            r.identifier: r.meta["author"] for r in self.rules if r.meta.get("author")
        }
        self.count = len(list(self.rules))

    @classmethod
    def unpack(cls, data):
        """Проверить подпись пакета VDB2/VDB3 до разделения базы и правил."""
        if not 72 < len(data) <= MAX_SIZE:
            raise ValueError("Неверный размер обновления.")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC)).verify(data[:64], data[64:])
        if data[64:68] not in (b"VDB2", b"VDB3"):
            raise ValueError("Неверный формат обновления.")
        sep = 72 + int.from_bytes(data[68:72], "little")
        if sep <= 72 or sep >= len(data):
            raise ValueError("Неверная граница разделов базы.")
        obj = cls.__new__(cls)
        obj.load(data[72:sep], data[sep:])
        if data[64:68] == b"VDB2" and obj.version == "SVM-06":
            raise ValueError("Для SVM-06 требуется VDB3.")
        return obj

    @property
    def age(self):
        """Вычислить возраст базы в календарных днях."""
        return (date.today() - date.fromisoformat(self.created)).days

    def installed(self, path):
        """Отличать отсутствие обновления от недоступного или повреждённого пакета."""
        try:
            info = path.lstat()
        except FileNotFoundError:
            return self
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Недопустимый тип установленного пакета.")
        return self.update(path)

    def update(self, source, destination=None):
        """Проверить ревизию и при необходимости заменить активный пакет через временный файл."""
        data = bounded(source)
        new = self.unpack(data)
        if new.revision < self.revision or new.created < self.created:
            raise ValueError("Более ранняя версия базы отклонена.")
        if destination:
            temporary = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
            try:
                with temporary as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temporary.name, destination)
            except OSError:
                Path(temporary.name).unlink(missing_ok=True)
                raise
        return new
