"""Проверка формата локализаций из отчёта 0.5.0. Только отдельная гостевая Windows."""

import ctypes
import io
import os
import struct
import sys
import zipfile
import zlib
from collections import Counter
from pathlib import Path

from verdict.scan import LIMIT, local, zip_directory
from verdict.zipcodecs import verified_blocks


def inspect():
    """Подсчитать признаки формата без записи, запуска или вывода содержимого."""
    verified = failed = 0
    failures = Counter()
    root = Path(os.environ["ProgramFiles"]) / "WindowsApps"
    kinds = Counter()
    prefixes = Counter()
    archives = methods = enc = same = stored = raw = wrapped = errors = 0
    for p in root.glob("Microsoft.MicrosoftSolitaireCollection_*/loc_archives/*/loc.archive"):
        if archives >= 100:
            break
        try:
            if local(p).st_size > LIMIT:
                continue
            with p.open("rb") as stream:
                data = stream.read(LIMIT + 1)
            if len(data) > LIMIT:
                continue
            zip_directory(data)
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                archives += 1
                budget = 32 * 1024**2
                for item in archive.infolist():
                    if item.compress_type != 34 or item.is_dir():
                        continue
                    methods += 1
                    if item.flag_bits & 1:
                        enc += 1
                        continue
                    pos = item.header_offset
                    start = pos + 30 + sum(struct.unpack_from("<HH", data, pos + 26))
                    end = start + item.compress_size
                    if end > len(data) or item.file_size > min(1048576, budget):
                        continue
                    budget -= item.file_size
                    chunk = data[start:end]
                    try:
                        for _ in verified_blocks(archive, item, data, lambda: False):
                            continue
                        verified += 1
                    except Exception as exc:
                        failed += 1
                        failures[
                            (
                                type(exc).__name__,
                                str(exc)[:65],
                                item.file_size,
                                item.compress_size,
                                chunk[:4].hex(),
                            )
                        ] += 1
                    kinds[struct.unpack_from("<H", data, pos + 8)[0]] += 1
                    prefixes[chunk[:4].hex()] += 1
                    if item.file_size == len(chunk):
                        same += 1
                        stored += zlib.crc32(chunk) == item.CRC
                    for bits in (-15, 15):
                        try:
                            decoder = zlib.decompressobj(bits)
                            value = decoder.decompress(chunk, item.file_size + 1)
                            if (
                                decoder.eof
                                and not decoder.unused_data
                                and len(value) == item.file_size
                                and zlib.crc32(value) == item.CRC
                            ):
                                if bits < 0:
                                    raw += 1
                                else:
                                    wrapped += 1
                        except zlib.error:
                            continue
        except (ValueError, OSError, zipfile.BadZipFile, struct.error):
            errors += 1
    return "\n".join(
        [
            "Microsoft Solitaire Collection · loc.archive",
            f"Архивов {archives} · ошибок {errors} · метод 34 в каталоге {methods}",
            f"Локальные заголовки (код, число) {kinds.most_common(3)}",
            f"Признак шифрования {enc} · одинаковая длина {same}",
            f"Длина и CRC совпали · без сжатия {stored} · Deflate {raw} · zlib {wrapped}",
            f"Brotli с проверкой длины и CRC32 · {verified} принято · {failed} отклонено",
            f"Отказы {failures.most_common(3)}",
            f"Частые префиксы (hex, число) {prefixes.most_common(3)}",
        ]
    )


if __name__ == "__main__" and getattr(sys, "frozen", False):
    ctypes.windll.user32.MessageBoxW(None, inspect(), "Вердикт-СВМ · проверка формата ZIP", 0)
