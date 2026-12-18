"""Проверка встроенной подписи локального PE через системный WinTrust без сетевого поиска."""

import ctypes as ct
import msvcrt
import os
import unicodedata
from hashlib import file_digest
from pathlib import Path
from uuid import UUID

from .review import PREFIX, pe_header
from .scan import local, unchanged

CONFIRMED = "Подпись подтверждена локально, отзыв не проверялся"
DWORD = ct.c_uint32
PTR = ct.c_void_p


class FileInfo(ct.Structure):
    """Файловый объект WINTRUST_FILE_INFO."""

    _fields_ = [("size", DWORD), ("path", ct.c_wchar_p), ("handle", PTR), ("subject", PTR)]


class TrustData(ct.Structure):
    """Параметры WINTRUST_DATA для проверки встроенной подписи без интерфейса."""

    _fields_ = [
        ("size", DWORD),
        ("policy", PTR),
        ("sip", PTR),
        ("ui", DWORD),
        ("revocation", DWORD),
        ("choice", DWORD),
        ("file", ct.POINTER(FileInfo)),
        ("state", DWORD),
        ("handle", PTR),
        ("url", PTR),
        ("flags", DWORD),
        ("context", DWORD),
        ("settings", PTR),
    ]


class Certificate(ct.Structure):
    """Начальные поля CRYPT_PROVIDER_CERT с указателем на контекст сертификата."""

    _fields_ = [("size", DWORD), ("context", PTR)]


def signer(dll, state):
    """Извлечь отображаемое имя проверенного подписанта до освобождения состояния."""
    if not state:
        return ""
    provider = dll.WTHelperProvDataFromStateData
    provider.argtypes = [PTR]
    provider.restype = PTR
    chain = dll.WTHelperGetProvSignerFromChain
    chain.argtypes = [PTR, DWORD, ct.c_int, DWORD]
    chain.restype = PTR
    certificate = dll.WTHelperGetProvCertFromChain
    certificate.argtypes = [PTR, DWORD]
    certificate.restype = ct.POINTER(Certificate)
    data = provider(state)
    primary = chain(data, 0, 0, 0) if data else None
    leaf = certificate(primary, 0) if primary else None
    if not leaf or leaf.contents.size < ct.sizeof(Certificate) or not leaf.contents.context:
        return ""
    get_name = ct.WinDLL("crypt32.dll", winmode=0x800).CertGetNameStringW
    get_name.argtypes = [PTR, DWORD, DWORD, PTR, ct.c_wchar_p, DWORD]
    get_name.restype = DWORD
    value = ct.create_unicode_buffer(256)
    n = get_name(leaf.contents.context, 4, 0, None, value, len(value))
    if not 1 < n < len(value) or any(unicodedata.category(c).startswith("C") for c in value.value):
        return ""
    return value.value


def verify(stream, path):
    """WTD_CACHE_ONLY_URL_RETRIEVAL и WTD_REVOCATION_CHECK_NONE. Не вызывать код объекта."""
    dll = ct.WinDLL("wintrust.dll", winmode=0x800)
    check = dll.WinVerifyTrust
    check.restype = ct.c_long
    check.argtypes = [PTR, PTR, ct.POINTER(TrustData)]
    guid = ct.create_string_buffer(UUID("00AAC56B-CD44-11D0-8CC2-00C04FC295EE").bytes_le)
    file = FileInfo(ct.sizeof(FileInfo), str(path), msvcrt.get_osfhandle(stream.fileno()), None)
    params = TrustData(
        size=ct.sizeof(TrustData), ui=2, choice=1, file=ct.pointer(file), state=1, flags=0x1010
    )
    try:
        if check(PTR(-1), guid, ct.byref(params)) != 0:
            return "Встроенная подпись не подтверждена", ""
        return CONFIRMED, signer(dll, params.handle)
    finally:
        params.state = 2
        check(PTR(-1), guid, ct.byref(params))


def inspect(hit):
    """Ограничить дополнительное чтение и связать подпись с хешем результата."""
    if hit["kind"] != "Файл":
        return "Не проверялась для этого типа объекта", ""
    path = Path(hit["path"])
    if path.suffix.lower() not in {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl"}:
        return "Не проверялась для этого формата", ""
    try:
        before = local(path)
        if before.st_size > 256 * 1024**2:
            return "Не проверялась для файлов свыше 256 МиБ", ""
        with path.open("rb") as stream:
            if not unchanged(before, os.fstat(stream.fileno())) or not pe_header(
                stream.read(PREFIX)
            ):
                return "Заголовок PE не подтверждён", ""
            stream.seek(0)
            if file_digest(stream, "sha256").hexdigest() != hit["digest"]:
                return "Файл изменился после проверки", ""
            stream.seek(0)
            status = verify(stream, path)
            if unchanged(before, os.fstat(stream.fileno())) and unchanged(before, local(path)):
                return status
            return "Файл изменился после проверки", ""
    except (OSError, ValueError, AttributeError, ct.ArgumentError):
        return "Проверка подписи недоступна", ""
