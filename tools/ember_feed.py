"""Подготовить только хеши Win32 из метаданных EMBER2024 без загрузки файлов ВПО."""

import hashlib
import json
import re
import struct
import time
import urllib.request
import zlib
from pathlib import Path

URL = (
    "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/"
    "3d23efef7c0f0b702c5024400cfff4c3744a3832/Win32_test.zip"
)
SIZE = 2593425203
SHA = "c05f6562dee3ace4195087be918eb00181e33bc31464c671fb5ba00c9dd5dfdb"


def chunks():
    """Запрашивать интервалы, проверяя ответ и общую сумму исходного ZIP."""
    from concurrent.futures import ThreadPoolExecutor

    def fetch(start):
        end = min(start + 16 * 1024**2, SIZE) - 1
        segment = f"bytes={start}-{end}"
        for n in range(4):
            try:
                request = urllib.request.Request(URL, headers={"Range": segment})
                with urllib.request.urlopen(request, timeout=50) as result:
                    if result.getheader("Content-Range") != f"bytes {start}-{end}/{SIZE}":
                        raise ValueError("Неверное смещение")
                    block = result.read(end - start + 2)
                    if len(block) != end - start + 1:
                        raise OSError("Неполный ответ")
                break
            except OSError:
                if n == 3:
                    raise
                time.sleep(2**n)
        return block

    h = hashlib.sha256()
    step = 16 * 1024**2
    with ThreadPoolExecutor(max_workers=3) as pool:
        for i in range(0, SIZE, step * 4):
            for block in pool.map(fetch, range(i, min(SIZE, i + step * 4), step)):
                h.update(block)
                yield block
    if h.hexdigest() != SHA:
        raise ValueError("Ошибка SHA-256 исходных данных")


def records(stream):
    """Проверить структуру закреплённого ZIP и прочесть записи без извлечения на диск."""
    buf = b""
    count = 0
    while True:
        while len(buf) < 256:
            buf += next(stream)
        if buf.startswith(b"PK\x01\x02"):
            for _ in stream:
                pass
            break
        magic, _, flags, mode, _, _, crc, left, raw, nl, xl = struct.unpack_from("<4s5H3I2H", buf)
        name = buf[30 : 30 + nl].decode("ascii")
        if (
            magic != b"PK\x03\x04"
            or flags
            or mode != 8
            or raw > 1200 * 1024**2
            or not re.fullmatch(r"[0-9_-]+Win32_test\.jsonl", name)
            or xl
        ):
            raise ValueError("Неожиданный формат набора")
        buf = buf[30 + nl :]
        unzip = zlib.decompressobj(-15)
        tail = b""
        size = check = 0
        while left:
            if not buf:
                buf = next(stream)
            n = min(left, len(buf), 1024**2)
            part = unzip.decompress(buf[:n], 16 * 1024**2)
            if unzip.unconsumed_tail or size + len(part) > raw:
                raise ValueError("Превышение объёма")
            left -= n
            buf = buf[n:]
            size += len(part)
            check = zlib.crc32(part, check)
            lines = (tail + part).split(b"\n")
            tail = lines.pop()
            if len(tail) > 4 * 1024**2:
                raise ValueError("Длина записи")
            yield from lines
        if tail:
            yield tail
        if size != raw or check != crc or not unzip.eof:
            raise ValueError("Ошибка контроля данных")
        count += 1
        print(name, count, flush=True)
    if count != 12:
        raise ValueError("Неполный набор")


def select(lines):
    """Требовать одновременно разметку и согласованное мнение движков."""
    selected, negative = set(), set()
    total = 0
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        digest = row["sha256"]
        if not re.fullmatch("[0-9a-f]{64}", digest) or row["file_type"] != "Win32":
            raise ValueError("Неверная запись")
        total += 1
        if row["label"] != 1:
            negative.add(digest)
            continue
        detected, engines = map(int, row["detection_ratio"].split("/"))
        if 30 <= detected <= engines and 2 * detected >= engines:
            selected.add(digest)
    print(
        "records, selected, conflicts, negative",
        total,
        len(selected),
        len(selected & negative),
        len(negative),
    )
    return sorted(selected - negative)


if __name__ == "__main__":
    entries = select(records(chunks()))
    data = b"".join(bytes.fromhex(h) for h in entries)
    print(len(entries), hashlib.sha256(data).hexdigest())
    Path(".work/stage25/ember.bin").write_bytes(data)
