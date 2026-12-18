"""Планы проверки Windows. Разбор источников без выполнения обнаруженных команд."""

import ctypes
import os
import re
import winreg
from collections import Counter
from pathlib import Path

import psutil
import pythoncom
import pywintypes
import win32api
import win32com.client
import win32file

from .layout import GAP, MAX_PREFIX, inspect_prefix
from .scan import inspect_sector

QUICK = "Быстрая"
FULL = "Полная"
BOOT = "Загрузочные секторы"


def elevated():
    """Определить доступность прав администратора в текущем процессе."""
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def drives():
    """Перечислить локальные фиксированные и съёмные тома."""
    return [
        Path(d)
        for d in win32api.GetLogicalDriveStrings().split("\0")
        if d and win32file.GetDriveType(d) in (2, 3)
    ]


def executable(raw):
    """Извлекает только локальный путь, не интерпретирует параметры запуска."""
    if not isinstance(raw, str) or len(raw) > 32768:
        return None
    s = os.path.expandvars(raw.strip())
    if s.lower().startswith("\\systemroot\\"):
        s = os.environ["SystemRoot"] + s[11:]
    if s.startswith("\\??\\"):
        s = s[4:]
    m = re.match(
        r'(?i)^"?([a-z]:\\[^":\r\n]*?\.(?:exe|com|sys|dll|bat|cmd|ps1|js|vbs|scr))(?=["\s,]|$)', s
    )
    if not m or ".." in Path(m[1]).parts:
        return None
    return Path(m[1])


def startup_registry():
    """Прочитать записи Run и RunOnce из доступных представлений реестра."""
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            for name in ("Run", "RunOnce"):
                try:
                    with winreg.OpenKey(
                        hive,
                        "Software\\Microsoft\\Windows\\CurrentVersion\\" + name,
                        0,
                        winreg.KEY_READ | view,
                    ) as key:
                        for i in range(winreg.QueryInfoKey(key)[1]):
                            yield winreg.EnumValue(key, i)[1]
                except FileNotFoundError:
                    continue


def tasks(cancel):
    """Собрать пути файлов из заданий планировщика с учётом отмены."""
    scheduler = win32com.client.Dispatch("Schedule.Service")
    scheduler.Connect()
    folders = [scheduler.GetFolder("\\")]
    while folders and not cancel():
        folder = folders.pop()
        folders.extend(folder.GetFolders(0))
        for task in folder.GetTasks(1):
            if cancel():
                return
            for action in task.Definition.Actions:
                if action.Type == 0:
                    yield action.Path


def consumers():
    """Перечислить файловые обработчики подписок WMI."""
    wmi = win32com.client.GetObject(r"winmgmts:\\.\root\subscription")
    for item in wmi.ExecQuery(
        "SELECT ExecutablePath,CommandLineTemplate FROM CommandLineEventConsumer"
    ):
        yield item.ExecutablePath or item.CommandLineTemplate
    for item in wmi.ExecQuery("SELECT ScriptFileName FROM ActiveScriptEventConsumer"):
        if item.ScriptFileName:
            yield item.ScriptFileName


def services():
    """Получить пути образов зарегистрированных служб."""
    for svc in psutil.win_service_iter():
        try:
            yield svc.binpath()
        except (psutil.Error, OSError):
            yield None


def processes():
    """Перечислить доступные пути запущенных процессов."""
    for proc in psutil.process_iter(["exe"]):
        yield proc.info.get("exe")


def quick_plan(result, cancel, admin):
    """Дедупликация образов при сохранении типа источника."""
    files = {}
    missing = Counter()
    for kind, source in [
        ("Процесс", processes),
        ("Run / RunOnce", startup_registry),
        ("Служба", services),
        ("Планировщик", lambda: tasks(cancel)),
        ("WMI", consumers),
    ]:
        if cancel():
            break
        try:
            for value in source():
                if cancel():
                    break
                path = executable(value)
                if path is None:
                    missing[kind] += 1
                else:
                    files.setdefault(path, kind)
        except (
            OSError,
            psutil.Error,
            pywintypes.com_error,
            pywintypes.error,
            ValueError,
            AttributeError,
            TypeError,
        ):
            result.skip(kind, "Источник доступен не полностью.")
    for kind, count in missing.items():
        result.skip(kind, f"Путь образа не получен для {count} записей.")
    folders = {}
    for var in ["APPDATA", "ProgramData"]:
        if os.getenv(var):
            folders[Path(os.environ[var]) / "Microsoft/Windows/Start Menu/Programs/Startup"] = (
                "Автозагрузка"
            )
    for var in ["TEMP", "TMP"]:
        if os.getenv(var):
            folders[Path(os.environ[var])] = "Временная папка"
    if admin:
        root = Path(os.environ["SystemRoot"])
        for name in ("Temp", "System32/drivers", "System32/Tasks", "SysWOW64"):
            folders[root / name] = "Системная папка"
    result.details.append(
        f"Быстрая проверка · уникальных образов {len(files)}, каталогов {len(folders)}."
    )
    return {**folders, **files}


def read_record(device, offset, sector_size, length=None):
    """Дескриптор физического диска имеет только GENERIC_READ. Размер кратен сектору."""
    if (
        not re.fullmatch(r"\\\\\.\\PhysicalDrive[0-9]{1,4}", device, re.I)
        or sector_size not in (512, 1024, 2048, 4096)
        or (length is not None and (length <= 0 or length > MAX_PREFIX or length % sector_size))
        or offset < 0
        or offset % sector_size
    ):
        raise ValueError("Неверные параметры чтения.")
    handle = win32file.CreateFile(
        device,
        win32file.GENERIC_READ,
        win32file.FILE_SHARE_READ | win32file.FILE_SHARE_WRITE,
        None,
        win32file.OPEN_EXISTING,
        0,
        None,
    )
    try:
        win32file.SetFilePointer(handle, offset, win32file.FILE_BEGIN)
        _, buf = win32file.ReadFile(handle, length or sector_size)
        if len(buf) != (length or sector_size):
            raise OSError("Неполная запись")
        return bytes(buf if length else buf[:512])
    finally:
        handle.Close()


def check_prefix(scanner, disk, first, mbr):
    """Чтение до границы, полученной от ОС, с жёстким ограничением размера."""
    size = int(disk.BytesPerSector or 512)
    name = f"Диск {disk.Index} · {GAP}"
    result = scanner.result
    if first is None or size not in (512, 1024, 2048, 4096) or first < size or first % size:
        result.skip(name, "Нельзя установить границу первого раздела.")
        return
    total = first - size
    if not total:
        return
    if total > MAX_PREFIX:
        result.skip(name, "Изучены только первые 8 МиБ перед разделом.")
    try:
        data = read_record(disk.DeviceID, size, size, min(total, MAX_PREFIX))
        inspect_prefix(name, mbr, data, size, scanner.db, result)
    except (ValueError, OSError, pywintypes.error):
        result.skip(name, "Не удалось проверить область перед разделом.")


def disk_records(scanner, admin):
    """Прочитать доступные записи дисков и разделов при наличии повышенных прав."""
    result = scanner.result
    if not admin:
        result.skip(BOOT, "Требуются права администратора Windows.")
        return
    try:
        wmi = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
        parts = {}
        first = {}
        for p in wmi.ExecQuery(
            "SELECT DiskIndex,StartingOffset,Bootable,BootPartition FROM Win32_DiskPartition"
        ):
            index = int(p.DiskIndex)
            offset = int(p.StartingOffset)
            first[index] = min(offset, first.get(index, offset))
            if p.Bootable or p.BootPartition:
                parts.setdefault(int(p.DiskIndex), set()).add(int(p.StartingOffset))
        disks = list(wmi.ExecQuery("SELECT DeviceID,Index,BytesPerSector FROM Win32_DiskDrive"))
        if not disks:
            result.skip(BOOT, "Нет доступных дисков.")
        for disk in disks:
            for offset in [0, *sorted(parts.get(int(disk.Index), []))]:
                if scanner.cancel():
                    return
                name = f"Диск {disk.Index} · " + ("MBR" if not offset else f"VBR +{offset}")
                try:
                    data = read_record(disk.DeviceID, offset, int(disk.BytesPerSector or 512))
                    inspect_sector(
                        name,
                        data,
                        scanner.db,
                        result,
                        physical=True,
                        volume=offset != 0,
                        baseline=scanner.baselines.get(name),
                    )
                    scanner.records[name] = data
                    if not offset and not scanner.cancel():
                        check_prefix(scanner, disk, first.get(int(disk.Index)), data)
                except (ValueError, OSError, pywintypes.error):
                    result.skip(name, "Не удалось прочитать сектор.")
    except (OSError, pywintypes.com_error, TypeError, ValueError, AttributeError):
        result.skip(BOOT, "Перечень дисков или разделов недоступен.")


def run_system(scanner, mode, admin):
    """Точка запуска только для явно выбранного режима в окне."""
    pythoncom.CoInitialize()
    try:
        if mode in (QUICK, BOOT):
            disk_records(scanner, admin)
        if mode == QUICK:
            entries = quick_plan(scanner.result, scanner.cancel, admin)
            scanner.origins = entries
            scanner.run(entries)
        elif mode == FULL:
            roots = drives()
            scanner.result.details.append(
                "Локальные и съёмные диски · " + ", ".join(map(str, roots))
            )
            if not roots:
                scanner.result.skip(FULL, "Нет доступных локальных дисков.")
            scanner.run(roots)
        scanner.result.stopped = scanner.cancel()
        return scanner.result
    finally:
        pythoncom.CoUninitialize()


def rebuild_image(source, reference, store, report, password):
    """Проверить зашифрованный резерв, затем создать отдельный IMG без записи на устройство."""
    import secrets
    from hashlib import sha256

    from . import vault
    from .scan import sector_data

    saved = store.read(report["id"])
    if (
        saved["mode"] != "Образ сектора"
        or saved["targets"] != [str(source)]
        or not saved.get("image_digest")
    ):
        raise ValueError("Повторите проверку исходного образа.")
    original = sector_data(source)
    if sha256(original).hexdigest() != saved["image_digest"]:
        raise ValueError("Содержимое образа изменилось.")
    code = sector_data(reference)
    if code[510:] != b"\x55\xaa":
        raise ValueError("У эталона отсутствует подпись.")
    for data in (original, code):
        if data[3:11] in (b"NTFS    ", b"EXFAT   ", b"MSDOS5.0", b"MSWIN4.1"):
            raise ValueError("Для VBR замена кода MBR не применяется.")
    (uid,) = vault.reserve(store, saved, {str(source): original}, password)
    meta = vault.verify_entry(store, uid, password)
    if meta["digest"] != saved["image_digest"] or not meta.get("image"):
        raise ValueError("Не удалось подтвердить резервную копию.")
    result = store.reports / ("MBR-" + secrets.token_hex(8) + ".img")
    merged = code[:440] + original[440:510] + code[510:]
    with vault.publish(result, merged):
        store.log("Образ MBR · резерв " + uid + " · " + result.name)
    return uid, result
