"""Статическая сверка имени и заголовка без открытия файла внешними средствами."""

import ntpath
import os
from hashlib import sha256

from .references import REFERENCES

PREFIX = 4096
MAX_ROWS = 500
MAX_CHARS = 500_000
DOCUMENTS = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".rtf",
        ".csv",
        ".txt",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".tif",
        ".tiff",
        ".webp",
        ".mp3",
        ".mp4",
        ".odt",
        ".ods",
        ".odp",
        ".wav",
        ".zip",
        ".rar",
        ".7z",
    }
)
PROGRAMS = frozenset({".exe", ".scr", ".com", ".cpl"})
SCRIPTS = frozenset({".cmd", ".bat", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"})
SHORTCUT = bytes.fromhex("4c000000 01140200 0000 0000 c000 000000000046")
REASONS = {
    "windivert": "Инструмент двойного назначения · возможный драйвер WinDivert. Может обрабатывать сетевой трафик. Сверьте издателя и назначение программы, установившей драйвер. Имя и формат не подтверждают подлинность.",
    "recent": "Недавние документы Windows · в LinkInfo указан одноимённый документ. Двойное расширение ярлыка сохранено для справки. Цель не открывалась и не проверялась.",
    "pe_data": "Расширение файла данных, заголовок программы Windows (PE)",
    "link_data": "Расширение файла данных, заголовок ярлыка Windows",
    "double_pe": "Двойное расширение · после имени документа или медиафайла идёт программа Windows",
    "double_link": "Двойное расширение · после имени файла данных идёт ярлык Windows",
    "double_script": "Имя с двойным расширением · последнее расширение относится к сценарию",
}


def pe_header(data):
    """Распознать согласованные признаки PE в ограниченном префиксе без загрузки образа."""
    if len(data) < 64 or not data.startswith(b"MZ"):
        return False
    offset = int.from_bytes(data[60:64], "little")
    if not 64 <= offset <= min(len(data), PREFIX) - 26:
        return False
    if not data.startswith(b"PE\0\0", offset):
        return False
    sections = int.from_bytes(data[offset + 6 : offset + 8], "little")
    optional = int.from_bytes(data[offset + 20 : offset + 22], "little")
    magic = data[offset + 24 : offset + 26]
    return (
        1 <= sections <= 96
        and optional >= 96
        and offset + 24 + optional <= min(len(data), PREFIX)
        and magic in (b"\x0b\x01", b"\x0b\x02")
    )


def reason(path, prefix):
    """Вернуть одно объяснение для выбранных типов. Одиночное MZ не считается признаком."""
    stem, ext = os.path.splitext(path)
    if ext.lower() == ".sys" and pe_header(prefix):
        if ntpath.basename(stem).lower() in {"windivert", "windivert32", "windivert64"}:
            return "windivert"
    ext = ext.lower()
    if ext in DOCUMENTS:
        if pe_header(prefix):
            return "pe_data"
        if len(prefix) >= 76 and prefix.startswith(SHORTCUT):
            return "link_data"
    elif ext in PROGRAMS or ext in SCRIPTS or ext == ".lnk":
        if os.path.splitext(stem.rstrip())[1].lower() not in DOCUMENTS:
            return None
        if ext in SCRIPTS:
            return "double_script"
        if ext in PROGRAMS and pe_header(prefix):
            return "double_pe"
        if ext == ".lnk" and len(prefix) >= 76 and prefix.startswith(SHORTCUT):
            return "double_link"
    return None


def recent_document(path, data):
    """Только локальный LinkInfo текущего профиля. Не разрешать ярлык и не открывать цель."""
    roaming = os.environ.get("APPDATA")
    if not roaming or not ntpath.isabs(roaming) or not 76 <= len(data) <= 65536:
        return False
    recent = ntpath.join(roaming, "Microsoft", "Windows", "Recent")
    if ntpath.dirname(path).lower() != recent.lower():
        return False
    flags = int.from_bytes(data[20:24], "little")
    # MS-SHLLINK §2.1.1. Не понижать при аргументах, подмене цели или особом запуске.
    if not flags & 2 or flags & ~(0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x80 | 0x80000):
        return False
    offset = 76
    if flags & 1:
        list_size = int.from_bytes(data[76:78], "little")
        if list_size < 2:
            return False
        offset += 2 + list_size
        if data[offset - 2 : offset] != bytes(2):
            return False
    block = data[offset:]
    length = int.from_bytes(block[:4], "little")
    header = int.from_bytes(block[4:8], "little")
    if not (header == 28 or header >= 36) or not header < length <= len(block):
        return False
    if int.from_bytes(block[8:12], "little") != 1:
        return False
    block = block[:length]
    wide = header >= 36
    start = int.from_bytes(block[28:32] if wide else block[16:20], "little")
    if not header <= start < length:
        return False
    raw = block[start:]
    try:
        if wide:
            end = next(i for i in range(0, len(raw) - 1, 2) if raw[i : i + 2] == b"\0\0")
            target = raw[:end].decode("utf-16le")
        else:
            target = raw[: raw.index(b"\0")].decode("ascii")
    except (UnicodeError, ValueError, StopIteration):
        return False
    return (
        len(target) > 3
        and target[0].isascii()
        and target[0].isalpha()
        and target[1:3] == ":\\"
        and ":" not in target[2:]
        and ntpath.basename(target).lower() == ntpath.basename(path)[:-4].lower()
    )


def record(result, path, digest, kind, reason, *, info=False, evidence=None):
    """Разделить квоты на справочные события и признаки, требующие решения."""
    bucket = "info" if info else "review"
    totals = result.info_kinds if info else result.review_kinds
    rows = result.infos if info else result.reviews
    if info:
        result.info_count += 1
    else:
        result.review_count += 1
    totals[kind] = totals.get(kind, 0) + 1
    counter = "_" + bucket + "_chars"
    used = getattr(result, counter, 0) + len(path) + sum(map(len, evidence or ()))
    if len(rows) < MAX_ROWS and used <= MAX_CHARS:
        setattr(result, counter, used)
        item = {"path": path, "kind": kind, "reason": reason, "sha256": digest}
        if evidence:
            item["rules"] = list(evidence)
        rows.append(item)


def inspect(result, path, prefix, digest, *, member=False, member_name=None):
    """Проверять имя отдельно от сигнатур. Для вложений нет доверия к пути."""
    kind = reason(member_name if member and member_name else path, prefix)
    if not kind:
        return
    if kind == "double_link" and not member and recent_document(path, prefix):
        record(result, path, digest, "recent", REASONS["recent"], info=True)
        return
    record(result, path, digest, kind, REASONS[kind])
    return REASONS[kind]


def reference(result, path, digest, names):
    """Сверить полный хеш объекта и все имена правил, включая дополнительные совпадения."""
    known = REFERENCES.get(digest)
    if not known or not names:
        return False
    fingerprint = sha256("\n".join(sorted(names)).encode()).hexdigest()
    if fingerprint != known[1]:
        return False
    reason = f"{known[0]} · SHA-256 и набор совпадений YARA ({len(names)}) совпали с эталоном."
    record(result, path, digest, "reference", reason, info=True, evidence=names)
    return True


def category(name, method):
    """Описать источник сигнала, не объявляя обнаруженный объект заражённым."""
    if name.startswith(("Test.", "Test_")):
        return "Учебный пример"
    if name.startswith("Talos.IOC."):
        return "Индикатор инцидента"
    if method == "YARA" and "PUA" in name.split("_"):
        return "Потенциально нежелательное ПО"
    return "Признаки вредоносного ПО"


def rows(result, key="reviews"):
    """Готовить для поиска путь и хеш, отдельно оставлять фильтруемую причину."""
    for item in result.get(key, []):
        text = item["path"] + "\nSHA-256 " + item["sha256"]
        if item.get("rules"):
            text += "\nПолный перечень правил YARA сохранён в HTML и JSON."
        yield (text, item["reason"])


def explain(name, category, note):
    """Пояснить наблюдавшиеся индикаторы, не делать вывод по имени файла."""
    if category == "Потенциально нежелательное ПО":
        note = "Правило относится к потенциально нежелательной программе. Проверьте источник и согласие на её установку."
    elif name == "ESET_Sparklinggoblin_Chacha20":
        note = "Правило отмечает реализацию ChaCha20. Криптографический код встречается и в обычных программах. Сверьте издателя и исходную поставку."
    elif name == "ESET_Kobalos_Ssh_Credential_Stealer":
        note = "Сработало правило для признаков Kobalos. Строки правила встречаются и в коллекциях сигнатур. Эталон содержимого не подтверждён."
    elif name == "SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1":
        note = "Обнаружены признаки, описанные для LockBit. Проверьте происхождение и цифровую подпись. Совпадение в антивирусной утилите возможно из-за встроенных сигнатур."
    elif name in ("DITEKSHEN_MALWARE_Win_Fatduke", "DITEKSHEN_MALWARE_Win_Agentteslav3"):
        note = (
            "Совпадение с индикаторами "
            + ("FatDuke" if name.endswith("Fatduke") else "Agent Tesla")
            + ". Сверьте подпись издателя и контрольную сумму с оригинальной поставкой. Заражение не подтверждено."
        )
    return note


def advice(name, method, category):
    """Отделять рекомендацию по совпадению от фактического решения пользователя."""
    if name == "Test.Hash.01":
        return "Восстановить"
    if method == "YARA" and category != "Учебный пример":
        return "Проверить происхождение"
    return "Оставить в карантине"
