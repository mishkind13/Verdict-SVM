"""Предварительная проверка 7z и RAR и чтение записей только в памяти."""

import ctypes
import os
from io import BytesIO
from pathlib import Path
from zlib import crc32

import rarfile as rar
import win32api

from .decoder import CHUNK, decoded


class PlainHeaders(rar.RAR3Parser):
    """Читать только заголовки. Старые подблоки комментариев не распаковывать."""

    def _parse_subblocks(self, h, hdata, pos):
        """Не передавать комментарии внешнему распаковщику."""
        raise ValueError("Старые сжатые комментарии RAR не поддерживаются.")


def seven_header(data, limit):
    """Сверить начальный заголовок, границы и CRC следующего заголовка до декодирования."""
    if len(data) < 32 or not data.startswith(b"7z\xbc\xaf\x27\x1c"):
        raise ValueError("Повреждён заголовок 7z.")
    from py7zr.archiveinfo import SignatureHeader
    from py7zr.exceptions import Bad7zFile

    try:
        h = SignatureHeader.retrieve(BytesIO(data[:32]))
    except Bad7zFile as exc:
        raise ValueError("Не совпадает CRC32 начального заголовка 7z.") from exc
    start = 32 + h.nextheaderofs
    if h.nextheadersize > limit or start + h.nextheadersize != len(data):
        raise ValueError("Неверные границы или превышен лимит заголовка 7z.")
    if crc32(memoryview(data)[start:]) != h.nextheadercrc:
        raise ValueError("Не совпадает CRC32 следующего заголовка 7z.")


def rar_index(data, count, limit, cancel):
    """Ограниченный проход по заголовкам rarfile 4.5 без открытия файлов или других томов."""
    if data.startswith(rar.RAR5_ID):
        magic, parser, kind = rar.RAR5_ID, rar.RAR5Parser, "rar5"
    elif data.startswith(rar.RAR_ID):
        magic, parser, kind = rar.RAR_ID, PlainHeaders, "rar"
    else:
        raise ValueError("Повреждён заголовок RAR.")
    source = BytesIO(data)
    source.seek(len(magic))
    reader = parser(source, None, True, "cp866", True, None, 0, True)
    main = False
    files = []
    used = 0
    for _ in range(count + 2):
        if cancel():
            return kind, []
        offset = source.tell()
        if kind == "rar5" and not any(b < 128 for b in data[offset + 4 : offset + 14]):
            raise ValueError("Не удалось прочитать размер заголовка RAR5.")
        try:
            h = reader._parse_block_header(source)
        except rar.Error as exc:
            raise ValueError("Повреждён заголовок или CRC32 RAR.") from exc
        if not h or h.data_offset <= offset or h.data_offset + h.add_size > len(data):
            raise ValueError("Неверная граница записи RAR.")
        used += h.data_offset - offset
        if used > limit:
            raise ValueError("Превышен лимит заголовков RAR.")
        if isinstance(h, rar.Rar5EncryptionInfo):
            raise ValueError("Зашифрованы заголовки RAR.")
        if not main:
            if h.type != rar.RAR_BLOCK_MAIN:
                raise ValueError("Отсутствует основной заголовок RAR.")
            if h.flags & rar.RAR_MAIN_PASSWORD:
                raise ValueError("Зашифрованы заголовки RAR.")
            if h.flags & rar.RAR_MAIN_VOLUME:
                raise ValueError("Многотомный RAR не поддерживается.")
            main = True
        elif h.type == rar.RAR_BLOCK_ENDARC:
            if h.flags & rar.RAR_ENDARC_NEXT_VOLUME:
                raise ValueError("Многотомный RAR не поддерживается.")
            if h.data_offset != len(data):
                raise ValueError("Данные после конца RAR.")
            return kind, files
        elif h.type == rar.RAR_BLOCK_FILE:
            if h.needs_password():
                raise ValueError("Зашифрованное вложение RAR.")
            if h.flags & (rar.RAR_FILE_SPLIT_BEFORE | rar.RAR_FILE_SPLIT_AFTER):
                raise ValueError("Многотомный RAR не поддерживается.")
            if h.file_redir or h.is_symlink():
                raise ValueError("Ссылка внутри RAR.")
            if getattr(h, "file_flags", 0) & rar.RAR5_FILE_FLAG_UNKNOWN_SIZE:
                raise ValueError("Не указан размер вложения RAR.")
            if not h.is_dir():
                if not h.is_file() or h.compress_size != h.add_size:
                    raise ValueError("Недопустимая запись RAR.")
                files.append(h)
            elif h.file_size or h.add_size:
                raise ValueError("Данные в записи каталога RAR.")
        elif h.type != rar.RAR_BLOCK_SUB:
            raise ValueError("Неподдерживаемый тип заголовка RAR.")
        source.seek(h.add_size, 1)
    raise ValueError("Превышен лимит записей RAR.")


def stored(data, h):
    """Ограничить несжатую запись её собственными границами."""
    if h.compress_size != h.file_size:
        raise ValueError("Не совпадают размеры несжатой записи RAR.")
    end = h.data_offset + h.file_size
    for pos in range(h.data_offset, end, CHUNK):
        yield data[pos : min(end, pos + CHUNK)]


def verified(h, blocks):
    """Сверять контрольную сумму каждого доступного вложения до проверки его сигнатур."""
    crc = 0
    blake = rar.Blake2SP() if h.blake2sp_hash is not None else None
    if h.CRC is None and not blake:
        raise ValueError("В записи RAR отсутствует поддерживаемая контрольная сумма.")
    for block in blocks:
        if blake:
            blake.update(block)
        crc = crc32(block, crc)
        yield block
    if h.CRC is not None and h.CRC != crc:
        raise ValueError("Не совпадает CRC32 записи RAR.")
    if blake and blake.digest() != h.blake2sp_hash:
        raise ValueError("Не совпадает BLAKE2sp записи RAR.")


def strict_blocks(pointer):
    """Не интерпретировать отрицательный код предупреждения декодера как длину данных."""
    from libarchive import ffi
    from libarchive.exception import ArchiveError

    buf = ctypes.create_string_buffer(CHUNK)
    while True:
        try:
            n = ffi.read_data(pointer, buf, CHUNK)
        except ArchiveError as exc:
            raise ValueError("Ошибка данных сжатого вложения. Проверка архива прервана.") from exc
        if n == 0:
            return
        if not 0 < n <= CHUNK:
            raise ValueError("Ошибка чтения сжатого вложения.")
        yield buf.raw[:n]


def rar_stream(data, count, cancel):
    """Читать RAR из памяти по индексу записи, без файлов, внешних программ и произвольных фильтров."""
    import rars

    options = rars.ReadOptions(
        max_member_output_bytes=32 << 20,
        max_total_output_bytes=96 << 20,
        max_reader_workspace_bytes=96 << 20,
        max_rar50_dictionary_bytes=64 << 20,
        max_rar50_buffered_member_bytes=32 << 20,
        max_header_count=count,
        max_header_bytes=2 << 20,
        allow_rar3_vm_programs=False,
        threads=1,
    )

    def blocks(archive, item):
        """Открыть запись после проверки её имени и размера в основном процессе."""
        try:
            with archive.open(item) as source:
                while not cancel() and (piece := source.read(CHUNK)):
                    yield piece
        except rars.ChecksumError as exc:
            raise ValueError("Не совпадает контрольная сумма вложения RAR.") from exc
        except rars.LimitExceeded as exc:
            raise ValueError("Превышено ограничение декодера RAR.") from exc
        except rars.Error as exc:
            raise ValueError("Вложение RAR повреждено или метод сжатия не поддерживается.") from exc

    try:
        with rars.RarFile(bytes(data), options=options, first_volume_only=True) as archive:
            for index, item in enumerate(archive.infolist()):
                if cancel():
                    return
                if index >= count:
                    raise ValueError("Слишком много элементов.")
                if not item.is_dir():
                    yield item.filename, item.file_size, blocks(archive, item)
    except rars.Error as exc:
        raise ValueError("Декодер не прочитал каталог RAR.") from exc


def native(data, kind, count, cancel):
    """Выбрать декодер только указанного формата в ограниченном процессе."""
    dll = Path(win32api.GetSystemDirectory()) / "archiveint.dll"
    if kind == "rar" or (kind == "rar5" and not dll.is_file()):
        yield from rar_stream(data, count, cancel)
        return
    if not dll.is_file():
        from .seven import entries

        try:
            yield from entries(data, count, cancel)
        except (MemoryError, ValueError):
            raise
        except Exception as exc:
            raise ValueError("Не удалось проверить 7z резервным декодером.") from exc
        return
    os.environ["LIBARCHIVE"] = str(dll)
    from libarchive import ffi, memory_reader
    from libarchive.entry import ArchiveEntry
    from libarchive.exception import ArchiveError

    try:
        with memory_reader(data, format_name=kind, filter_name="none") as reader:
            for index in range(count + 1):
                if cancel():
                    return
                entry = ArchiveEntry(reader._pointer, "utf-8")
                code = ffi.read_next_header2(reader._pointer, entry._entry_p)
                if code == ffi.ARCHIVE_EOF:
                    return
                if code != 0:
                    raise ValueError("Предупреждение при чтении заголовка архива.")
                if index == count:
                    raise ValueError("Слишком много элементов.")
                if entry.issym or entry.islnk:
                    raise ValueError("Ссылка внутри архива.")
                if not entry.isdir:
                    if not entry.isfile or not isinstance(entry.pathname, str):
                        raise ValueError("Неподдерживаемая запись.")
                    yield entry.pathname, entry.size, strict_blocks(reader._pointer)
    except ArchiveError as exc:
        raise ValueError(
            "Декодер не прочитал архив. Возможны повреждение, шифрование или неподдерживаемое сжатие."
        ) from exc


def members(data, kind, count, limit, cancel, guard=None):
    """Отдать поток записей и признак возможности продолжить после ошибки одной записи."""
    if kind == "7zip":
        seven_header(data, limit)
        stream = decoded(data, kind, count, cancel, guard)
        try:
            for name, size, blocks in stream:
                yield name, size, blocks, kind, False
        finally:
            stream.close()
        return
    codec, files = rar_index(data, count, limit, cancel)
    if all(h.compress_type == rar.RAR_M0 for h in files):
        for h in files:
            if cancel():
                return
            yield h.filename, h.file_size, verified(h, stored(data, h)), kind, True
        return
    stream = decoded(data, codec, count, cancel, guard)
    try:
        for h in files:
            if cancel():
                return
            entry = next(stream, None)
            if cancel():
                return
            if (
                not entry
                or entry[0].replace("\\", "/") != h.filename.replace("\\", "/")
                or entry[1] != h.file_size
            ):
                raise ValueError("Каталог RAR расходится с результатом декодирования.")
            yield h.filename, h.file_size, verified(h, entry[2]), kind, False
        if next(stream, None) is not None:
            raise ValueError("Лишняя запись при декодировании RAR.")
    finally:
        stream.close()
