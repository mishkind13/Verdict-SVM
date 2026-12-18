"""Чтение простых 7z в дочернем процессе без системного декодера и выгрузки файлов."""

from io import BytesIO
from zlib import crc32

from .decoder import CHUNK

UNSUPPORTED = "Этот способ упаковки 7z требует системного декодера."


def pieces(source, stream, member, end):
    """Выдавать блоки по запросу и подтвердить CRC до завершения записи."""
    left = member.uncompressed
    check = 0
    while left:
        pos = source.tell()
        size = min(left, CHUNK)
        data = stream.decompress(source, size)
        if source.tell() > end or len(data) > size or (not data and pos == source.tell()):
            raise ValueError("Нарушена граница потока 7z.")
        if data:
            left -= len(data)
            check = crc32(data, check)
            yield data
    if check != member.crc32 and not (member.emptystream and member.crc32 is None):
        raise ValueError("Не совпадает CRC32 вложения 7z.")


def entries(data, count, cancel):
    """Поддержать один поток Copy или LZMA2 с контрольными суммами файлов."""
    import py7zr

    with BytesIO(data) as source, py7zr.SevenZipFile(source, blocksize=CHUNK) as archive:
        if archive.needs_password():
            raise ValueError("Зашифрованный 7z.")
        if len(archive.files) > count:
            raise ValueError("Превышено число вложений 7z.")
        main = archive.header.main_streams
        if not main or not main.packinfo or len(main.packinfo.packsizes) != 1:
            raise ValueError(UNSUPPORTED)
        folders = main.unpackinfo.folders
        if len(folders) != 1 or len(folders[0].coders) != 1:
            raise ValueError(UNSUPPORTED)
        folder = folders[0]
        codec = folder.coders[0]
        props = codec.get("properties") or b""
        if codec["method"] == b"\x21":
            if len(props) != 1 or props[0] > 26:
                raise ValueError("Превышен лимит словаря 7z.")
        elif codec["method"] != b"\0" or props:
            raise ValueError(UNSUPPORTED)
        start = archive.afterheader + main.packinfo.packpos
        packed = main.packinfo.packsizes[0]
        end = start + packed
        if start != 32 or end > len(data):
            raise ValueError("Неверные границы потока 7z.")
        files = []
        for f in archive.files:
            if f.is_symlink or f.is_junction or f.is_socket:
                raise ValueError("Ссылка или специальная запись 7z.")
            if f.is_directory and f.emptystream and not f.uncompressed:
                continue
            if (
                not f.is_file
                or f.uncompressed < 0
                or (f.emptystream and f.uncompressed)
                or (not f.emptystream and (f.folder is not folder or f.crc32 is None))
            ):
                raise ValueError(UNSUPPORTED)
            files.append(f)
        if sum(f.uncompressed for f in files) != folder.get_unpack_size():
            raise ValueError("Размеры записей 7z не согласованы.")
        source.seek(start)
        stream = folder.get_decompressor(packed)
        for f in files:
            if cancel():
                return
            yield f.filename, f.uncompressed, pieces(source, stream, f, end)
        if source.tell() != end or (stream.crc is not None and not stream.check_crc()):
            raise ValueError("Поток 7z не подтверждён полностью.")
