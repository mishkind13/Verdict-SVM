"""Проверка служебной области перед первым разделом по ограниченному буферу."""

from hashlib import sha256
from struct import unpack_from
from zlib import crc32

from .scan import Finding

MAX_PREFIX = 8 * 1024**2
GAP = "До первого раздела"


def usable_start(buf, size):
    """Исключить проверенную первичную таблицу разделов GUID из области поиска."""
    if len(buf) < size or buf[:8] != b"EFI PART":
        raise ValueError("Нет первичного заголовка таблицы разделов GUID.")
    length, checksum = unpack_from("<II", buf, 12)
    if not 92 <= length <= size:
        raise ValueError("Некорректная длина заголовка таблицы разделов GUID.")
    header = bytearray(buf[:length])
    header[16:20] = bytes(4)
    if crc32(header) != checksum:
        raise ValueError("Не совпадает CRC32 заголовка таблицы разделов GUID.")
    current, backup, first, last = unpack_from("<QQQQ", buf, 24)
    start, count, width, expected = unpack_from("<QIII", buf, 72)
    if not (
        current == 1
        and start == 2
        and 0 < count <= 16384
        and 128 <= width <= 4096
        and width % 128 == 0
        and first <= last < backup
    ):
        raise ValueError("Некорректные границы таблицы разделов GUID.")
    stop = size + count * width
    if stop > len(buf) or stop > (first - 1) * size:
        raise ValueError("Таблица разделов GUID выходит за пределы исследованной области.")
    if crc32(buf[size:stop]) != expected:
        raise ValueError("Не совпадает CRC32 таблицы разделов GUID.")
    return ((stop + size - 1) // size) * size


def embedded_pe(data):
    """Искать согласованные признаки заголовка PE без загрузки объекта."""
    start = 0
    while (pos := data.find(b"MZ", start)) >= 0:
        if pos + 64 > len(data):
            break
        delta = unpack_from("<I", data, pos + 60)[0]
        offset = pos + delta
        if (
            64 <= delta <= 65536
            and offset + 26 <= len(data)
            and data[offset : offset + 4] == b"PE\0\0"
        ):
            sections = unpack_from("<H", data, offset + 6)[0]
            magic = unpack_from("<H", data, offset + 24)[0]
            if 1 <= sections <= 96 and magic in (0x10B, 0x20B):
                return pos
        start = pos + 2
    return None


def inspect_prefix(name, mbr, buf, size, db, result):
    """buf начинается с LBA 1. В отчёт попадают смещения, хеш и основания предупреждений."""
    protective_mbr = any(mbr[i] == 0xEE for i in range(450, 510, 16))
    problems = []
    start = 0
    if protective_mbr or buf.startswith(b"EFI PART"):
        if not protective_mbr:
            problems.append("Отсутствует защитная запись MBR")
        try:
            start = usable_start(buf, size)
            result.details.append(
                f"{name} · CRC32 первичного заголовка и таблицы разделов GUID совпадают."
            )
        except ValueError as exc:
            problems.append(str(exc))
    data = buf[start:]
    result.processed_bytes += len(buf)
    result.prefix_bytes += len(data)
    result.details.append(f"{name} · исследовано {len(data)} байт с позиции {size + start}.")
    pos = embedded_pe(data)
    if pos is not None:
        problems.append(f"Признаки PE на смещении {size + start + pos}")
    rules = getattr(db, "sector_rules", None)
    if rules:
        for i in range(0, len(data) - 511, size):
            if data[i + 510 : i + 512] == b"\x55\xaa":
                matches = rules.match(data=data[i : i + 512], timeout=1)
                if matches:
                    problems.append(f"{matches[0].rule} на смещении {size + start + i}")
                    break
    if problems:
        result.add_hit(
            Finding(
                name,
                ", ".join(problems),
                GAP,
                sha256(buf).hexdigest(),
                "Структура и сигнатуры",
                "Обнаружено отклонение перед первым разделом. Возможна штатная служебная область. Сверьте с разметкой и эталонной копией.",
                "Проверить вручную",
                source="Проверка области перед первым разделом",
                indicator="Boot.Layout",
            )
        )
