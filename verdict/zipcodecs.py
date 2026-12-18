"""Потоковые декодеры отдельных записей ZIP с проверкой границ, длины и CRC32."""

import bz2
import lzma
import struct
import zipfile
from copy import copy
from zlib import crc32

import brotli

CHUNK = 65536
MAX_DICT = 16 * 1024**2
CUSTOM = 34


def lzma_reader(payload):
    """Проверить поля ZIP-LZMA до выделения памяти под словарь LZMA1."""
    if len(payload) < 10 or int.from_bytes(payload[2:4], "little") != 5:
        raise ValueError("Неверный заголовок ZIP-LZMA.")
    val = payload[4]
    dictionary = int.from_bytes(payload[5:9], "little")
    pb, rem = divmod(val, 45)
    lp, lc = divmod(rem, 9)
    if not 4096 <= dictionary <= MAX_DICT or pb > 4 or lp + lc > 4:
        raise ValueError("Недопустимые параметры словаря ZIP-LZMA.")
    opts = {"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": lc, "lp": lp, "pb": pb}
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[opts])


def decode(payload, method, size, cancel):
    """Ограничивать выдачу декодера, не принимать лишние данные и усечённый поток."""
    is_br = method == CUSTOM
    cursor = 0
    if is_br:
        decoder = brotli.Decompressor()
    elif method == zipfile.ZIP_LZMA:
        decoder = lzma_reader(payload)
        cursor = 9
    elif method == zipfile.ZIP_BZIP2:
        decoder = bz2.BZ2Decompressor()
    else:
        raise ValueError("Нет декодера для записи ZIP.")
    produced = 0
    while not cancel():
        if decoder.is_finished() if is_br else decoder.eof:
            if cursor != len(payload) or (not is_br and decoder.unused_data):
                raise ValueError("Лишние данные в потоке ZIP.")
            return
        piece = b""
        if decoder.can_accept_more_data() if is_br else decoder.needs_input:
            piece = payload[cursor : cursor + CHUNK]
            # У Brotli готовые данные могут оставаться после последнего входного блока.
            if not piece and not is_br:
                raise ValueError("Неполный поток ZIP.")
            cursor += len(piece)
        block = (
            decoder.process(piece, output_buffer_limit=CHUNK)
            if is_br
            else decoder.decompress(piece, max_length=CHUNK)
        )
        if not piece and not block and not (decoder.is_finished() if is_br else decoder.eof):
            if cursor == len(payload):
                raise ValueError("Неполный поток ZIP.")
            if not (decoder.can_accept_more_data() if is_br else decoder.needs_input):
                raise ValueError("Остановлен разбор записи ZIP.")
        produced += len(block)
        if produced > size:
            raise ValueError("Фактический размер превысил заявленный.")
        if block:
            yield block


def verified_blocks(archive, obj, data, cancel):
    """Принять нестандартный метод 34 только при полном совпадении длины и CRC после Brotli."""
    pos = obj.header_offset
    if pos < 0 or pos + 30 > archive.start_dir:
        raise ValueError("Неверное смещение записи ZIP.")
    flags, method = struct.unpack_from("<HH", data, pos + 6)
    if flags != obj.flag_bits or method != obj.compress_type or flags & 0x41:
        raise ValueError("Заголовки записи ZIP не согласованы.")
    if method == zipfile.ZIP_LZMA and not flags & 2:
        raise ValueError("ZIP-LZMA без признака конца потока не поддерживается.")
    start = pos + 30 + sum(struct.unpack_from("<HH", data, pos + 26))
    end = start + obj.compress_size
    if end > archive.start_dir:
        raise ValueError("Запись пересекает каталог ZIP.")
    # ZipFile проверяет исходное имя, сигнатуру и наложение записей. Данные не читаем
    # через ZipExtFile. Собственный декодер получает только проверенный диапазон.
    header = copy(obj)
    header.compress_type = zipfile.ZIP_STORED
    with archive.open(header):
        checksum = count = 0
        try:
            for block in decode(memoryview(data)[start:end], method, obj.file_size, cancel):
                count += len(block)
                checksum = crc32(block, checksum)
                yield block
        except brotli.error as exc:
            raise ValueError("Метод ZIP 34 не подтверждён как Brotli.") from exc
        except (lzma.LZMAError, OSError) as exc:
            raise ValueError("Данные сжатой записи ZIP повреждены.") from exc
        if not cancel() and (count != obj.file_size or checksum != obj.CRC):
            raise ValueError("Не совпадают размер или CRC32 записи ZIP.")
