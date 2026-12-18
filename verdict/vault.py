"""Обратимый учебный карантин для подтверждённых обнаружений."""

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

import win32api
import win32con
import win32file
from gostcrypto import gostcipher as cipher
from gostcrypto import gostpbkdf

from . import ledger
from .scan import LIMIT, local
from .storage import encode, require_space, stamp

ALLOWED = {
    "Контроль.txt": b"VERDICT-SVM-CHECK-01",
    "Маркер.txt": b"hello VERDICT-SVM-LAB-MARKER-02 end",
}


def keys(password, salt):
    """Дополнительный затратный этап перед PBKDF2 на Стрибоге-512."""
    seed = hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024**2)
    raw = gostpbkdf.new(bytearray(seed), salt=bytearray(salt), counter=1000).derive(64)
    return raw[:32], raw[32:]


def tag(key, data):
    """Вычислить имитовставку для шифротекста и связанных данных."""
    mac = cipher.new("kuznechik", key[:], cipher.MODE_MAC)
    mac.update(bytearray(data))
    return bytes(mac.digest(16))


def transform(key, iv, data):
    """Применить гаммирование Кузнечика с заданной синхропосылкой."""
    ctr = cipher.new("kuznechik", key[:], cipher.MODE_CTR, init_vect=bytearray(iv))
    return bytes(ctr.encrypt(bytearray(data)))


def location(store, meta, db=None):
    """Допустим отдельный файл из результата, никогда не вложение или компонент Windows."""
    path = Path(meta["path"])
    if meta.get("kind") != "Файл" or not path.is_absolute():
        raise ValueError("Можно изолировать только отдельный файл.")
    local(path.parent)
    if (
        path.parent.parent == store.lab
        and re.fullmatch("Опыт-[a-f0-9]{8}", path.parent.name)
        and path.name in ALLOWED
        and meta["digest"] == hashlib.sha256(ALLOWED[path.name]).hexdigest()
    ):
        return path
    if not db or meta.get("name", "").startswith(("Test_", "Test.Hash")):
        raise ValueError("Действие недоступно для этого источника.")
    protected = [store.root, Path(os.environ["SystemRoot"])]
    if getattr(sys, "frozen", False):
        protected.append(Path(sys.executable).parent)
    if any(path.is_relative_to(folder) for folder in protected):
        raise ValueError("Операция в защищённом каталоге запрещена.")
    if not re.fullmatch("[a-f0-9]{64}", meta["digest"]):
        raise ValueError("Неверный идентификатор.")
    return path


def require_admin():
    """Для рабочих файлов и секторов требуются повышенные права Windows."""
    from .system import elevated

    if not elevated():
        raise ValueError(
            "Для рабочего карантина запустите программу от имени администратора Windows."
        )


def container_folder(store, meta):
    """Выбрать учебный либо рабочий каталог с учётом полномочий."""
    if meta.get("demo") is True and meta["kind"] == "Файл":
        return store.demo_vault
    require_admin()
    return store.vault


def secure_directory(folder):
    """Ограничить наследуемый доступ к новым контейнерам на NTFS."""
    import ntsecuritycon
    import win32api
    import win32con as wc
    import win32security as sec

    from .system import elevated

    local(folder.parent)
    folder.mkdir(exist_ok=True)
    local(folder)
    acl = sec.ACL()
    ids = [
        sec.CreateWellKnownSid(sec.WinBuiltinAdministratorsSid),
        sec.CreateWellKnownSid(sec.WinLocalSystemSid),
    ]
    if not elevated():
        token = sec.OpenProcessToken(win32api.GetCurrentProcess(), wc.TOKEN_QUERY)
        ids.append(sec.GetTokenInformation(token, sec.TokenUser)[0])
    for sid in ids:
        acl.AddAccessAllowedAceEx(sec.ACL_REVISION, 3, ntsecuritycon.FILE_ALL_ACCESS, sid)
    sec.SetNamedSecurityInfo(
        str(folder),
        sec.SE_FILE_OBJECT,
        sec.DACL_SECURITY_INFORMATION | sec.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        acl,
        None,
    )


@contextmanager
def read_locked(path, maximum, write=False, inspect_only=False):
    """До завершения операции удерживать исходный объект без доступа на запись/подмену."""
    info = local(path)
    if info.st_nlink != 1 or not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise ValueError("Необходим обычный файл до 16 МиБ без жёстких ссылок.")
    access = win32file.GENERIC_READ
    if not inspect_only:
        access |= win32con.DELETE
    if write:
        access |= win32file.GENERIC_WRITE
    handle = win32file.CreateFile(
        str(path),
        access,
        win32file.FILE_SHARE_READ,
        None,
        win32file.OPEN_EXISTING,
        0x00200000,
        None,
    )
    try:
        args = win32file.GetFileInformationByHandle(handle)
        if (
            args[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or args[7] != 1
            or args[5]
            or args[6] != info.st_size
        ):
            raise ValueError("Объект изменился.")
        if any(title != "::$DATA" for _, title in win32file.FindStreams(str(path))):
            raise ValueError("Файл содержит дополнительные потоки NTFS. Перенос отменён.")
        data = win32file.ReadFile(handle, info.st_size)[1]
        if len(data) != info.st_size:
            raise ValueError("Неполное чтение.")
        yield handle, data
    finally:
        handle.Close()


WRONG_VOLUME = "Буква диска принадлежит другому тому. Подключите исходный том под прежней буквой и повторите операцию."
NO_VOLUME = "Исходный том недоступен. Подключите его под прежней буквой и повторите операцию."


def serial(handle):
    """Получить 32-битный номер тома непосредственно из открытого файла."""
    return win32file.GetFileInformationByHandle(handle)[4] & 0xFFFFFFFF


def check_volume(path, expected):
    """Не считать отсутствие диска отсутствием файла. Исключить обращение к сетевому пути."""
    if len(path.drive) != 2 or not path.is_absolute() or path.drive.startswith("\\"):
        raise ValueError("Нужен путь к локальному файлу.")
    if win32file.GetDriveType(path.anchor) not in (2, 3, 6):
        raise ValueError(NO_VOLUME)
    try:
        current = win32api.GetVolumeInformation(path.anchor)[1] & 0xFFFFFFFF
    except (OSError, win32api.error) as exc:
        raise ValueError(NO_VOLUME) from exc
    if expected is not None and current != expected:
        raise ValueError(WRONG_VOLUME)


def identity(handle):
    """Фиксировать том, индекс файла и время создания для проверки после перезапуска."""
    info = win32file.GetFileInformationByHandle(handle)
    return [info[4], info[8], info[9], int(info[1].timestamp() * 1_000_000)]


def disposition(handle, remove):
    """Изменять состояние удаления только у открытого и проверенного объекта."""
    win32file.SetFileInformationByHandle(handle, win32file.FileDispositionInfo, remove)


@contextmanager
def publish(path, data, volume=None):
    """Запретить замену и чтение незавершённого файла, проверить запись до отмены удаления."""
    local(path.parent)
    if (
        path.is_reserved()
        or path.name.endswith((" ", "."))
        or ":" in path.name
        or path.name in ("", ".", "..")
    ):
        raise ValueError("Недопустимый путь назначения.")
    handle = win32file.CreateFile(
        str(path),
        win32file.GENERIC_READ | win32file.GENERIC_WRITE | win32con.DELETE,
        0,
        None,
        win32file.CREATE_NEW,
        0x00200000,
        None,
    )
    try:
        disposition(handle, True)
        if volume is not None and serial(handle) != volume:
            raise ValueError(WRONG_VOLUME)
        status, n = win32file.WriteFile(handle, data)
        if status or n != len(data):
            raise ValueError("Неполная запись файла.")
        win32file.FlushFileBuffers(handle)
        win32file.SetFilePointer(handle, 0, win32file.FILE_BEGIN)
        saved = win32file.ReadFile(handle, len(data) + 1)[1]
        if saved != data:
            raise ValueError("Проверка записанного файла не пройдена.")
        disposition(handle, False)
        if win32file.GetFileInformationByHandle(handle)[7] != 1:
            disposition(handle, True)
            raise ValueError("Неверное число ссылок на новый файл.")
        yield handle
    finally:
        handle.Close()


def zero_block(handle, size):
    """Записать ровно один ограниченный блок, не меняя длину контейнера."""
    status, n = win32file.WriteFile(handle, bytes(size))
    if status or n != size:
        raise ValueError("Не удалось перезаписать контейнер целиком.")


def erase(handle, length):
    """Проверить перезапись открытого контейнера перед его удалением."""
    win32file.SetFilePointer(handle, 0, win32file.FILE_BEGIN)
    for part in ledger.chunks(length):
        zero_block(handle, part.stop - part.start)
    win32file.FlushFileBuffers(handle)
    win32file.SetFilePointer(handle, 0, win32file.FILE_BEGIN)
    for part in ledger.chunks(length):
        size = part.stop - part.start
        if win32file.ReadFile(handle, size)[1] != bytes(size):
            raise ValueError("Перезапись не подтверждена.")
    disposition(handle, True)


def decode(blob, meta, pair):
    """Проверить имитовставку до расшифрования и сверить SHA-256 содержимого."""
    if (
        not blob.startswith(b"VQR1")
        or len(blob) < 44
        or not hmac.compare_digest(tag(pair[1], blob[:-16] + encode(meta).encode()), blob[-16:])
    ):
        raise ValueError("Имитовставка неверна. Восстановление заблокировано.")
    data = transform(pair[0], blob[20:28], blob[28:-16])
    if hashlib.sha256(data).hexdigest() != meta["digest"]:
        raise ValueError("Контрольная сумма объекта не совпадает.")
    return data


def seal(store, meta, password, data, source=None):
    """Проверить криптографию, зафиксировать намерение и удерживать VQR до переноса."""
    require_space(store.root, len(data) + 44)
    uid = meta["id"]
    salt, iv = os.urandom(16), os.urandom(8)
    pair = keys(password, salt)
    blob = b"VQR1" + salt + iv + transform(pair[0], iv, data)
    blob += tag(pair[1], blob + encode(meta).encode())
    decode(blob, meta, pair)
    folder = container_folder(store, meta)
    secure_directory(folder)
    path = folder / (uid + ".vqr")
    op = "put" if source is not None else "reserve"
    job = ledger.start(
        store, op, meta, blob, pair[1], identity(source) if source is not None else None
    )
    with publish(path, blob):
        if source is not None:
            disposition(source, True)
    return job


SECTOR = "Резерв сектора"


def reserve(store, report, records, password):
    """Фиксировать только данные уже выполненного чтения внутри зашифрованных контейнеров."""
    ledger.available(store)
    require_space(store.root)
    saved = store.read(report["id"])
    image = saved["mode"] == "Образ сектора"
    if image:
        if len(saved["targets"]) != 1 or not saved.get("image_digest"):
            raise ValueError("Повторите проверку образа.")
        expected = {saved["targets"][0]: saved["image_digest"]}
    else:
        expected = saved["result"].get("sectors", {})
    if (
        not records
        or expected != {k: hashlib.sha256(v).hexdigest() for k, v in records.items()}
        or any(len(v) != 512 for v in records.values())
    ):
        raise ValueError("Повторите чтение секторов.")
    require_admin()
    store.authenticate(password, create=True)
    identifiers = []
    for name, data in records.items():
        uid = secrets.token_hex(16)
        meta = {
            "scan": report["id"],
            "time": stamp(),
            "id": uid,
            "kind": SECTOR,
            "path": name,
            "name": SECTOR,
            "digest": expected[name],
        }
        if image:
            meta["image"] = True
        job = seal(store, meta, password, data)
        ledger.complete(store, job, "Резерв сектора · " + name, change="insert")
        identifiers.append(uid)
    return identifiers


def baselines(store):
    """Получить контрольные суммы записей из последних доступных резервов."""
    result = {}
    for meta in entries(store):
        if (
            meta["kind"] == SECTOR
            and not meta.get("image")
            and (store.vault / (meta["id"] + ".vqr")).is_file()
        ):
            result.setdefault(meta["path"], meta["digest"])
    return result


def isolate(store, report, hit, password, db=None):
    """После подтверждения оператором перепроверить сигнатуру и зашифровать один объект."""
    from .samples import demo_catalog

    ledger.available(store)
    require_space(store.root)
    uid = secrets.token_hex(16)
    meta = dict(hit, scan=report["id"], time=stamp(), id=uid, demo=False)
    src = location(store, meta, db)
    if hit not in store.read(report["id"])["result"]["hits"]:
        raise ValueError("Объект изменился в отчёте.")
    if (
        src.is_relative_to(store.lab)
        and src.name in ALLOWED
        and meta["digest"] == hashlib.sha256(ALLOWED[src.name]).hexdigest()
    ):
        db = demo_catalog()
        meta["demo"] = True
    else:
        require_admin()
    store.authenticate(password, create=True)
    with read_locked(src, LIMIT) as (source, data):
        if hashlib.sha256(data).hexdigest() != meta["digest"]:
            raise ValueError("Объект изменился после проверки.")
        if db.hashes.get(meta["digest"]) != meta["name"] and not any(
            m.rule == meta["name"] for m in db.rules.match(data=data, timeout=3)
        ):
            raise ValueError("Сигнатура не подтверждена текущей базой.")
        meta["volume_serial"] = serial(source)
        job = seal(store, meta, password, data, source)
    ledger.complete(store, job, "Помещён в карантин", "В карантине", "insert")
    return uid


def entries(store):
    """Загрузить метаданные контейнеров для представления карантина."""
    return [
        json.loads(row[0])
        for row in store.con.execute("SELECT meta FROM vault ORDER BY rowid DESC")
    ]


def checked_entry(store, uid, password):
    """Проверить полномочия и идентификатор перед любым доступом к VQR."""
    store.authenticate(password)
    if not re.fullmatch("[a-f0-9]{32}", uid):
        raise ValueError("Неизвестный объект.")
    row = store.con.execute("SELECT meta FROM vault WHERE id=?", (uid,)).fetchone()
    if not row:
        raise ValueError("Нет записи карантина.")
    meta = json.loads(row[0])
    path = container_folder(store, meta) / (uid + ".vqr")
    if meta["id"] != uid:
        raise ValueError("Повреждены метаданные контейнера.")
    return path, meta


def verify_entry(store, uid, password):
    """Проверить имитовставку, хеш и привязку метаданных без выгрузки содержимого."""
    try:
        path, meta = checked_entry(store, uid, password)
        with read_locked(path, LIMIT + 44, inspect_only=True) as (_, blob):
            if len(blob) < 44:
                raise ValueError("Повреждён контейнер.")
            data = decode(blob, meta, keys(password, blob[4:20]))
            if meta["kind"] == SECTOR and len(data) != 512:
                raise ValueError("Размер записи не совпадает.")
    except Exception:
        store.log("Проверка целостности карантина", False)
        raise
    store.log("Проверена целостность карантина · " + uid)
    return meta


def destination(store, meta):
    """Установить путь выгрузки из проверенных метаданных."""
    if meta["kind"] == SECTOR:
        local(store.reports)
        return store.reports / ("Sector-" + meta["id"] + ".img")
    check_volume(Path(meta["path"]), meta.get("volume_serial"))
    return location(store, meta, not meta.get("demo"))


def release(store, uid, password, delete=False):
    """Удерживать проверенный файл до удаления VQR, не заменять существующие объекты."""
    ledger.available(store)
    require_space(store.root)
    path, meta = checked_entry(store, uid, password)
    with read_locked(path, LIMIT + 44, delete) as (container, blob):
        if len(blob) < 44:
            raise ValueError("Повреждён контейнер.")
        pair = keys(password, blob[4:20])
        data = decode(blob, meta, pair)
        if delete:
            job = ledger.start(store, "erase", meta, blob, pair[1], identity(container))
            erase(container, len(blob))
        else:
            sector = meta["kind"] == SECTOR
            if sector and len(data) != 512:
                raise ValueError("Размер сектора не совпадает.")
            target = destination(store, meta)
            if target.exists():
                raise ValueError("Путь уже занят. Существующий файл сохранён.")
            require_space(target.parent, len(data))
            job = ledger.start(store, "image" if sector else "restore", meta, blob, pair[1])
            with publish(target, data, meta.get("volume_serial")):
                if not sector:
                    disposition(container, True)
            if sector:
                ledger.complete(store, job, "Сектор сохранён в отдельный образ · " + target.name)
                return target
    action = "Удалено из карантина" if delete else "Восстановлено"
    ledger.complete(store, job, action, action, "remove")


def present(path):
    """Различать отсутствие, недоступность и неподдерживаемый тип файла."""
    local(path.parent)
    try:
        local(path)
    except FileNotFoundError:
        return False
    return True


def verified_copy(path, job, pair):
    """Сверить VQR с намерением и подлинными метаданными перед изменением индекса."""
    with read_locked(path, LIMIT + 44, inspect_only=True) as (_, blob):
        if hashlib.sha256(blob).hexdigest() != job["digest"]:
            raise ValueError("Контейнер изменился. Автоматическая сверка невозможна.")
        data = decode(blob, job["meta"], pair)
        if job["meta"]["kind"] == SECTOR and len(data) != 512:
            raise ValueError("Размер сектора не совпадает.")


def resume_put(store, job, path, pair):
    """Сохранить обе копии при прерывании между записью VQR и удалением исходника."""
    meta = job["meta"]
    if not present(path):
        if job["op"] == "put":
            source = destination(store, meta)
            if not present(source):
                raise ValueError("Нет доступа к обеим копиям. Сверка остановлена.")
            with read_locked(source, LIMIT, inspect_only=True) as (handle, data):
                if (
                    identity(handle) != job["identity"]
                    or hashlib.sha256(data).hexdigest() != meta["digest"]
                ):
                    raise ValueError("Исходный файл изменился. Нужна ручная проверка.")
        return ledger.complete(
            store, job, "Контейнер не был создан. Повторите проверку.", success=False
        )
    verified_copy(path, job, pair)
    if job["op"] == "reserve":
        return ledger.complete(store, job, "Резерв сектора добавлен в карантин.", change="insert")
    try:
        exists = present(destination(store, meta))
    except (OSError, ValueError):
        exists = True
    if exists:
        return ledger.complete(
            store,
            job,
            "Копия добавлена в карантин. Проверьте исходный путь. Повторите сканирование перед переносом.",
            "Копия в карантине · проверьте исходный путь",
            "insert",
            False,
        )
    return ledger.complete(
        store, job, "Перенос подтверждён. Контейнер проверен.", "В карантине", "insert"
    )


def resume_erase(store, job, path, pair):
    """Завершить подтверждённое удаление того же VQR или уже обнулённого файла."""
    if present(path):
        with read_locked(path, LIMIT + 44, True) as (handle, blob):
            if identity(handle) != job["identity"] or len(blob) != job["length"]:
                raise ValueError("Вместо контейнера найден другой объект. Удаление запрещено.")
            if any(blob):
                if hashlib.sha256(blob).hexdigest() == job["digest"]:
                    decode(blob, job["meta"], pair)
                elif not ledger.interrupted_erase(blob, job):
                    raise ValueError("Контейнер изменился. Удаление остановлено.")
            erase(handle, len(blob))
        note = "Перезапись и удаление завершены."
    else:
        note = (
            "Контейнер отсутствует после решения об удалении. Перезапись повторно не проверялась."
        )
    return ledger.complete(store, job, note, "Удалено из карантина", "remove")


def resume_restore(store, job, path, pair):
    """Не перезаписывать восстановленный файл и не удалять оставшийся исправный VQR."""
    meta = job["meta"]
    image = job["op"] == "image"
    retained = present(path)
    if retained:
        verified_copy(path, job, pair)
    elif image:
        raise ValueError("Не найден резерв сектора.")
    target = destination(store, meta)
    if not present(target):
        if retained:
            return ledger.complete(store, job, "Файл не создан. Контейнер сохранён.", success=False)
        raise ValueError("Не обнаружены ни восстановленный файл, ни контейнер.")
    with read_locked(target, LIMIT, inspect_only=True) as (handle, data):
        if "volume_serial" in meta and serial(handle) != meta["volume_serial"]:
            raise ValueError(WRONG_VOLUME)
        if hashlib.sha256(data).hexdigest() != meta["digest"]:
            if not retained:
                raise ValueError(
                    "Содержимое восстановленного файла изменилось. Нужна ручная проверка."
                )
            return ledger.complete(
                store, job, "По пути находится другой файл. Контейнер сохранён.", success=False
            )
        if image:
            return ledger.complete(store, job, "Образ подтверждён. Резерв сохранён.")
        if retained:
            return ledger.complete(
                store,
                job,
                "Проверены обе копии. Контейнер оставлен в карантине.",
                "Восстановлено · копия в карантине",
            )
        return ledger.complete(
            store, job, "Восстановление подтверждено.", "Восстановлено", "remove"
        )


def reconcile(store, password, expected):
    """Подтвердить одну показанную оператору операцию. Не извлекать данные заново."""
    require_space(store.root)
    store.authenticate(password)
    item = ledger.pending(store)
    if not item or item[0] != expected:
        raise ValueError("Состояние карантина изменилось. Обновите список.")
    job, signature = item
    meta = job["meta"]
    pair = keys(password, bytes.fromhex(job["salt"]))
    if not hmac.compare_digest(signature, ledger.proof(pair[1], encode(job))):
        raise ValueError("Не подтверждена подлинность операции. Файлы не изменены.")
    path = container_folder(store, meta) / (meta["id"] + ".vqr")
    if job["op"] in ("put", "reserve"):
        return resume_put(store, job, path, pair)
    row = store.con.execute("SELECT meta FROM vault WHERE id=?", (meta["id"],)).fetchone()
    if not row or row[0] != encode(meta):
        raise ValueError("Изменилась запись карантина.")
    if job["op"] == "erase":
        return resume_erase(store, job, path, pair)
    return resume_restore(store, job, path, pair)
