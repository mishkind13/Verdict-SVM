"""Проверка локальных данных без запуска файлов или извлечения архивов на диск."""

import ctypes
import math
import mmap
import os
import stat
import struct
import time
import zipfile
from collections import Counter, OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field
from functools import lru_cache, partial
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PureWindowsPath
from threading import Lock

import yara

from . import containers, decoder, review
from .memory import bound_memory
from .metrics import GAP_SECONDS
from .zipcodecs import CUSTOM, verified_blocks

LIMIT = 16 * 1024**2
MAP_GUARD = 128 * 1024**2
YARA_LIMIT = 1024 * 1024**2
ARCHIVE_LIMIT = 64 * 1024**2
MEMBER_LIMIT = 32 * 1024**2
BUDGET = 96 * 1024**2
MAX_ENTRIES = 8192
MAX_DIRECTORY = 2 * 1024**2
RATIO = 100
ARCHIVES = {".zip": "zip", ".7z": "7zip", ".rar": "rar"}


READERS = 6
CACHE_ENTRIES = 8192
PARALLEL_LIMIT = 4 * 1024**2
BANDS = ("До 64 КиБ", "64 КиБ – 2 МиБ", "2 – 16 МиБ", "Свыше 16 МиБ")


def band(size):
    """Индекс группы. Равенство на каждой границе относится к меньшей группе."""
    return int(size > 65536) + int(size > 2 * 1024**2) + int(size > LIMIT)


class SourceChanged(ValueError):
    """Файл изменился в ходе чтения. Допустима одна повторная проверка с начала."""


def unchanged(a, b):
    """Сверить файл после открытия и повторно после обработки."""
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns) == (
        b.st_dev,
        b.st_ino,
        b.st_size,
        b.st_mtime_ns,
    )


class ReadClock:
    """Считать занятое чтением время один раз, даже когда несколько потоков читают одновременно."""

    def __init__(self):
        """Начать сеанс с нулевой длительностью."""
        self.lock = Lock()
        self.active = 0
        self.total = self.worker_seconds = self.longest = 0.0
        self.slow = self.longest_size = 0
        self.groups = [
            {"label": label, "attempts": 0, "files": 0, "bytes": 0, "worker_seconds": 0.0}
            for label in BANDS
        ]

    @contextmanager
    def measure(self, size=0):
        """Учесть также неудавшиеся чтения. Сумму по потокам сохранять отдельно."""
        with self.lock:
            tick = time.perf_counter()
            if not self.active:
                self.start = tick
            self.active += 1
        try:
            yield
        finally:
            with self.lock:
                end = time.perf_counter()
                if end - tick > self.longest:
                    self.longest = end - tick
                    self.longest_size = size
                self.slow += int(end - tick >= GAP_SECONDS)
                self.worker_seconds += end - tick
                group = self.groups[band(size)]
                group["attempts"] += 1
                group["worker_seconds"] += end - tick
                self.active -= 1
                if not self.active:
                    self.total += end - self.start


_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_attributes = _kernel.GetFileAttributesW
_attributes.argtypes = [ctypes.c_wchar_p]
_attributes.restype = ctypes.c_uint32
_drive_type = _kernel.GetDriveTypeW
_drive_type.argtypes = [ctypes.c_wchar_p]
_drive_type.restype = ctypes.c_uint32
UNAVAILABLE = stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE


def under_exclusion(exclude, parent):
    """Сопоставить каталог с неизменяемым списком исключений текущего сеанса."""
    return any(parent.is_relative_to(e) for e in exclude)


def parent_names(parent):
    """Разобрать только текст пути. Здесь нет сведений о состоянии файловой системы."""
    path = Path(parent)
    chain = (*reversed(path.parents), path)
    for part in chain:
        if part.is_reserved() or part.name.endswith((" ", ".")):
            raise ValueError("Служебное имя Windows.")
    return tuple(map(str, chain))


def scan_info(path, names):
    """Запросить текущие атрибуты каждого предка и полные сведения о самом объекте."""
    if (
        not path.is_absolute()
        or len(path.drive) != 2
        or ":" in str(path)[2:]
        or path.drive.startswith("\\")
        or ".." in path.parts
    ):
        raise ValueError("Нужен абсолютный путь к локальному файлу.")
    if _drive_type(path.anchor) not in (2, 3, 5, 6):
        raise ValueError("Сетевые устройства не поддерживаются.")
    if path.is_reserved() or path.name.endswith((" ", ".")):
        raise ValueError("Служебное имя Windows.")
    if path.name:
        for folder in names(str(path.parent)):
            flags = _attributes(folder)
            if flags == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
            if flags & UNAVAILABLE:
                raise ValueError("Ссылка или облачный объект.")
            if not flags & stat.FILE_ATTRIBUTE_DIRECTORY:
                raise NotADirectoryError(folder)
    info = path.lstat()
    if info.st_file_attributes & UNAVAILABLE:
        raise ValueError("Ссылка или облачный объект.")
    return info


def local(path):
    """Запрет сетевых, специальных путей, альтернативных потоков и точек повторного анализа."""
    return scan_info(Path(path), parent_names)


def archive_type(data, name):
    """Определить формат архива по началу данных или расширению имени."""
    for magic, kind in [
        (b"PK\x03\x04", "zip"),
        (b"7z\xbc\xaf\x27\x1c", "7zip"),
        (b"Rar!\x1a\x07", "rar"),
    ]:
        if data.startswith(magic):
            return kind
    return ARCHIVES.get(os.path.splitext(name)[1].lower())


def safe_member(name):
    """Отклонить специальные имена, абсолютные пути и переходы к родителю."""
    p = PureWindowsPath(name)
    return (
        bool(name)
        and "\x00" not in name
        and not p.anchor
        and ".." not in p.parts
        and ":" not in name
        and bool(p.parts)
        and len(name) <= 4096
        and not any(ord(c) < 32 or c in '<>"|?*' for c in name)
        and all(
            not part.endswith((" ", ".")) and not PureWindowsPath(part).is_reserved()
            for part in p.parts
        )
    )


def zip_directory(data):
    """Проверить реальное число записей и размеры каталога до создания объектов ZipInfo."""
    pos = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if pos < 0 or pos + 22 > len(data):
        raise ValueError("Архив повреждён.")
    disk, start, here, count, size, offset, comment = struct.unpack_from("<4H2IH", data, pos + 4)
    if pos + 22 + comment != len(data):
        raise ValueError("Неверная граница ZIP.")
    if pos >= 20 and data[pos - 20 : pos - 16] == b"PK\x06\x07":
        volume, record, disks = struct.unpack_from("<IQI", data, pos - 16)
        if volume or disks != 1 or record + 56 > pos - 20:
            raise ValueError("Неверный указатель ZIP64.")
        magic, length, _, _, disk, start, here, count, size, offset = struct.unpack_from(
            "<4sQHHIIQQQQ", data, record
        )
        if (
            magic != b"PK\x06\x06"
            or length < 44
            or record + 12 + length != pos - 20
            or offset + size != record
        ):
            raise ValueError("Повреждён каталог ZIP64.")
        pos = record
    if disk or start or count != here:
        raise ValueError("Многотомный ZIP не поддерживается.")
    if size > MAX_DIRECTORY or count > MAX_ENTRIES:
        raise ValueError("Превышен лимит каталога ZIP.")
    cursor = pos - size
    if cursor < offset:
        raise ValueError("Неверное смещение каталога ZIP.")
    for _ in range(count):
        if cursor + 46 > pos or data[cursor : cursor + 4] != b"PK\x01\x02":
            raise ValueError("Повреждена запись каталога ZIP.")
        cursor += 46 + sum(struct.unpack_from("<HHH", data, cursor + 28))
    if cursor != pos:
        raise ValueError("Неверное число записей ZIP.")
    return count


def zip_blocks(archive, obj, data, cancel):
    """Ограничить размер каждой порции, включая распаковку BZIP2."""
    if obj.flag_bits & 1:
        raise ValueError("Зашифрованное вложение ZIP.")
    if obj.file_size > max(1, obj.compress_size) * RATIO:
        raise ValueError("Слишком высокая степень сжатия.")
    if obj.compress_type in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA, CUSTOM):
        yield from verified_blocks(archive, obj, data, cancel)
    elif obj.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
        with archive.open(obj) as f:
            while not cancel() and (block := f.read(65536)):
                yield block
    else:
        raise ValueError(f"Метод сжатия ZIP не поддерживается · {obj.compress_type}.")


def zip_members(data, cancel):
    """Проверять записи независимо друг от друга в границах общего лимита."""
    count = zip_directory(data)
    with zipfile.ZipFile(BytesIO(data)) as archive:
        if len(archive.infolist()) != count:
            raise ValueError("Неверное число записей ZIP.")
        for obj in archive.infolist():
            if cancel():
                return
            if not obj.is_dir():
                method = {
                    0: "Без сжатия",
                    8: "Deflate",
                    12: "BZIP2",
                    14: "LZMA",
                    CUSTOM: "Brotli (34)",
                }.get(obj.compress_type, "ZIP")
                yield (
                    obj.orig_filename,
                    obj.file_size,
                    zip_blocks(archive, obj, data, cancel),
                    method,
                    True,
                )


def match_names(matches):
    """Сохранить один результат на объект и все имена правил, не удерживая буфер YARA."""
    if len(matches) > 1:
        return tuple(m.rule for m in matches)
    return matches[0].rule if matches else None


@dataclass
class Finding:
    """Сведения об одном совпадении и последующем решении оператора."""

    path: str
    name: str
    kind: str
    digest: str
    method: str
    note: str
    advice: str = "Оставить в карантине"
    action: str = "Без изменений"
    entropy: float | None = None
    source: str = "Локальная база"
    analysis: dict = field(default_factory=dict)
    origin: str = ""
    indicator: str = ""
    baseline: str = ""
    publisher: str = ""
    signature_status: str = ""
    category: str = ""
    rules: list = field(default_factory=list)


@dataclass
class Result:
    """Сводка проверки с отдельными счётчиками обработанных объектов и ограничений."""

    checked: int = 0
    skipped: int = 0
    hits: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    stopped: bool = False
    details: list = field(default_factory=list)
    processed_bytes: int = 0
    auto_analysis: dict = field(default_factory=dict)
    elapsed: float = 0
    timing: dict = field(default_factory=dict)
    max_read_seconds: float = 0
    slow_reads: int = 0
    longest_size: int = 0
    memory_limit: int = 0
    memory_status: str = ""
    main_quota: int = 0
    memory_samples: int = 0
    memory_errors: int = 0
    sampled_peak: int = 0
    file_checks: list = field(default_factory=list)
    trace_omitted: int = 0
    info_count: int = 0
    info_kinds: dict = field(default_factory=dict)
    infos: list = field(default_factory=list)
    review_count: int = 0
    review_kinds: dict = field(default_factory=dict)
    reviews: list = field(default_factory=list)
    image_digest: str = ""
    large_scanned: int = 0
    hash_only: int = 0
    extended_yara: int = 0
    max_yara_bytes: int = 0
    retries: int = 0
    retry_success: int = 0
    expanded_archives: int = 0
    expanded_members: int = 0
    expanded_issues: int = 0
    archive_limited: int = 0
    sectors: dict = field(default_factory=dict)
    prefix_bytes: int = 0
    hashed_bytes: int = 0
    hash_worker_seconds: float = 0
    read_groups: list = field(default_factory=list)
    reader_limit: int = 0
    hash_seconds: float = 0
    members_checked: int = 0
    files_hashed: int = 0
    yara_files: int = 0
    decoder_peak: int = 0
    decoder_depth: int = 0
    decoder_quota: int = 0
    decoder_runs: int = 0
    decoder_timeouts: int = 0
    decoder_unmeasured: bool = False
    peak_bytes: int = 0
    startup_seconds: float = 0
    hash_mbps: float = 0
    limit_counts: dict = field(default_factory=dict)

    archives_seen: int = 0
    archive_formats: dict = field(default_factory=dict)
    member_methods: dict = field(default_factory=dict)
    archive_issues: dict = field(default_factory=dict)
    archive_overflow: bool = False
    members_skipped: int = 0

    reused_files: int = 0
    reused_members: int = 0

    def add_hit(self, finding):
        """Сохранить полное совпадение и передать снимок строки для предварительного просмотра."""
        self.hits.append(finding)
        publish = getattr(self, "publish", None)
        if publish is not None:
            publish(self.checked, self.skipped, len(self.hits), finding)

    def container(self, kind):
        """Считать контейнеры каждого формата независимо от усечения списка путей."""
        self.archives_seen += 1
        stats = self.archive_formats.setdefault(
            kind, {"seen": 0, "limited": 0, "members": 0, "bytes": 0}
        )
        stats["seen"] += 1
        return stats

    def archive_skip(self, archive, reason, member=None):
        """Разделить проблемы всего архива и отдельных вложений, сохраняя цепочку имён."""
        name = str(archive)
        if member is not None:
            self.members_skipped += 1
        self.skip(member if member is not None else name, reason)
        if name not in self.archive_issues:
            used = getattr(self, "_group_size", 0) + len(name) + len(reason)
            if used > 1000000 or len(self.archive_issues) >= 2000:
                self.archive_overflow = True
                return
            self._group_size = used
        record = self.archive_issues.setdefault(name, {"members": 0, "issues": 0, "first": reason})
        record["issues"] += 1
        record["members"] += int(member is not None)

    def skip(self, path, reason):
        """Учесть ограничение и сохранить путь в пределах лимита подробного отчёта."""
        self.skipped += 1
        self.limit_counts[reason] = self.limit_counts.get(reason, 0) + 1
        location = str(path)
        used = getattr(self, "_details_size", 0) + len(location) + len(reason)
        if len(self.errors) < 20000 and used <= 5000000:
            self.errors.append([location, reason])
            self._details_size = used


def sector(path, db, result):
    """Разобрать отдельную 512-байтовую запись. Никогда не открывать устройства."""
    inspect_sector(path, sector_data(path), db, result)


def sector_data(path):
    """Прочитать ровно одну загрузочную запись из обычного файла IMG или BIN."""
    info = local(path)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_size != 512
        or path.suffix.lower() not in (".img", ".bin")
    ):
        raise ValueError("Нужен отдельный образ сектора размером 512 байт.")
    with path.open("rb") as stream:
        data = stream.read(513)
    if len(data) != 512:
        raise ValueError("Размер изменился.")
    return data


def windows_reference(data, vbr, refs):
    """Сверка инвариантной части кода. Совпадение не отменяет проверку остальных полей."""
    if vbr:
        if data[3:11] != b"NTFS    ":
            return None
        ends = [0x183, 0x180, 0x18C, 0x18A]
        for end in ends:
            code = data[:3] + data[0x54:end]
            label = refs.get(sha256(code).hexdigest())
            if label and label.endswith(" VBR"):
                return label
    else:
        for end in (0x12C, 0x162, 0x163):
            label = refs.get(sha256(data[:end]).hexdigest())
            if label and label.endswith(" MBR"):
                return label
    return None


def inspect_sector(path, data, db, result, physical=False, volume=False, baseline=None):
    """Сопоставить запись с резервом и сигнатурами, проверить структуру разделов."""
    if len(data) != 512:
        raise ValueError("Неполная запись.")
    vbr = volume or data[3:11] in (b"NTFS    ", b"EXFAT   ", b"MSDOS5.0", b"MSWIN4.1")
    kind = "VBR" if vbr else "MBR"
    if not physical:
        result.image_digest = sha256(data).hexdigest()
    issues = []
    if physical:
        checksum = sha256(data).hexdigest()
        result.sectors[str(path)] = checksum
        result.processed_bytes += len(data)
        if baseline and baseline != checksum:
            issues.append("Изменение с момента резервирования")
        elif baseline:
            result.details.append(f"{path} · совпадает с резервной копией.")
    if data[-2:] != b"\x55\xaa":
        issues.append("Нет подписи 55 AA")
    if not vbr:
        parts = []
        for i in range(446, 510, 16):
            row = data[i : i + 16]
            if not any(row):
                continue
            start, n = struct.unpack_from("<II", row, 8)
            if row[0] not in (0, 128) or not row[4] or not start or not n:
                issues.append("Ошибка таблицы разделов")
            if row[4] == 238:
                kind = "Защитная MBR (таблица разделов GUID)"
                if start != 1:
                    issues.append("Неверное начало защитного раздела")
            if any(start < b and start + n > a for a, b in parts):
                issues.append("Пересечение разделов")
            parts.append((start, start + n))
    digest = sha256(data[:446]).hexdigest()
    if digest in db.boot:
        issues.append(db.boot[digest])
    rules = getattr(db, "sector_rules", None)
    matches = rules.match(data=data, timeout=2) if rules and not vbr else []
    issues.extend(m.rule for m in matches)
    reference = db.refs.get(digest) or windows_reference(data, vbr, db.refs)
    ref = (
        ("Совпадает фрагмент кода · " + reference)
        if reference
        else "Код отсутствует в базе эталонов"
    )
    result.details.append(
        f"{kind} · {ref}. "
        + (f"{path} · только чтение" if physical else "Проверена только запись из файла.")
    )
    result.checked += 1
    if issues:
        result.add_hit(
            Finding(
                str(path),
                ", ".join(issues),
                kind,
                sha256(data).hexdigest(),
                "YARA · MBR" if matches else "Структура и хеш",
                "Отклонение в образе не подтверждает наличие буткита. Сверьте с эталоном.",
                "Проверить вручную",
                source="OpenPetya-Defense · YARA" if matches else "Структура и контрольные суммы",
                indicator=matches[0].rule if matches else ("Boot.VBR" if vbr else "Boot.MBR"),
            )
        )


class MatchCache:
    """Отрицательные результаты YARA для неизменяемых буферов в пределах одного запуска."""

    def __init__(self):
        """Ограничить число ключей независимо от количества проверяемых объектов."""
        self.keys = OrderedDict()
        self.lock = Lock()

    def seen(self, key):
        """Перенести используемую запись в конец очереди."""
        with self.lock:
            if key not in self.keys:
                return False
            self.keys.move_to_end(key)
            return True

    def remember(self, key):
        """Хранить только размер и SHA-256, без путей и содержимого."""
        with self.lock:
            self.keys[key] = None
            if len(self.keys) > CACHE_ENTRIES:
                self.keys.popitem(last=False)


class Scanner:
    """Один сеанс. Ограничения на распаковку общие для всех вложений одного файла."""

    def __init__(
        self,
        db,
        cancel=lambda: False,
        progress=lambda *args: None,
        exclude=(),
        hashes=(),
        restrict_system=False,
        internal=(),
    ):
        """Зафиксировать исключения и подготовить независимые счётчики сеанса."""
        self.db = db
        self.cancel = cancel
        self.progress = progress
        self.exclude = tuple(exclude)
        self.hashes = set(hashes)
        self.result = Result()
        self.guard = decoder.Guard(self.result)
        self.trace = {}
        self.clock = ReadClock()
        self.cache = MatchCache()
        self.last = 0
        self.records = {}
        self.baselines = {}
        self.origins = {}
        self.origin = ""
        self.restrict_system = restrict_system
        self.internal = set(internal)
        self.windows = Path(os.environ["SystemRoot"])
        self.parent_names = lru_cache(maxsize=128)(parent_names)
        self.exact_exclusions = frozenset(self.exclude)
        self.excluded_parent = lru_cache(maxsize=128)(partial(under_exclusion, self.exclude))

    def prepare(self, path):
        """Проверить путь непосредственно перед чтением. Крупные файлы оставить основному потоку."""
        if self.cancel():
            return None
        info = scan_info(path, self.parent_names)
        if (
            self.restrict_system
            and path.is_relative_to(self.windows)
            and (stat.S_ISDIR(info.st_mode) or path not in self.origins)
        ):
            raise ValueError("Системный каталог требует прав администратора Windows.")
        if stat.S_ISDIR(info.st_mode):
            return "folder"
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Нестандартный объект")
        if info.st_size > PARALLEL_LIMIT:
            return "large"
        return self.read_file(path, info)

    def directory(self, path):
        """Перечислять один каталог без накопления списка имён. Ошибка локальна для каталога."""
        try:
            if not stat.S_ISDIR(scan_info(path, self.parent_names).st_mode):
                raise ValueError("Объект изменился")
            with os.scandir(path) as items:
                for entry in items:
                    yield Path(entry.path)
        except ValueError as exc:
            self.result.skip(path, str(exc))
        except OSError:
            self.result.skip(path, "Объект отсутствует, занят или недоступен")

    def candidates(self, roots, directories):
        """Держать открытым только один каталог. При отсутствии новых путей ждать читателей."""
        while True:
            if directories:
                yield from self.directory(directories.pop())
            elif roots:
                yield roots.pop()
            else:
                yield None

    def notify(self, path):
        """Обновлять путь и счётчики внутри архивов с той же частотой, что и при обходе диска."""
        now = time.monotonic()
        if now - self.last > 0.08:
            self.progress(
                self.result.checked, self.result.skipped, len(self.result.hits), str(path)
            )
            self.last = now

    def run(self, targets, boot=False, *, trace_files=False):
        """Обрабатывать результаты в порядке выдачи. На каждого читателя приходится одно задание."""
        self.cache = MatchCache()
        queue = list(map(Path, targets))
        if trace_files and not boot:
            self.result.trace_omitted = max(0, len(queue) - 32)
            self.trace = {
                p: {"path": str(p), "status": "Нет результата", "sha256": ""} for p in queue[:32]
            }
        waiting = deque()
        self.result.reader_limit = 0 if boot else READERS
        directories = []
        with (
            closing(self.candidates(queue, directories)) as paths,
            ThreadPoolExecutor(max_workers=READERS, thread_name_prefix="VerdictRead") as pool,
        ):
            while not self.cancel():
                while len(waiting) < READERS and not self.cancel():
                    path = next(paths)
                    if path is None:
                        break
                    if path in self.internal:
                        continue
                    if self.exclude and (
                        path in self.exact_exclusions or self.excluded_parent(path.parent)
                    ):
                        self.result.skip(path, "Исключено по пути")
                        continue
                    waiting.append((path, None if boot else pool.submit(self.prepare, path)))
                if not waiting or self.cancel():
                    break
                path, future = waiting.popleft()
                self.notify(path)
                try:
                    if boot:
                        sector(path, self.db, self.result)
                        continue
                    try:
                        item = future.result()
                        if item == "large":
                            item = self.read_large(path)
                    except SourceChanged:
                        if self.cancel():
                            break
                        self.result.retries += 1
                        # Всё чтение повторяется синхронно, без повторного обхода каталогов.
                        item = self.read_large(path)
                        if item is not None and not self.cancel():
                            self.result.retry_success += 1
                    if self.cancel():
                        break
                    if item == "folder":
                        self.trace.pop(path, None)
                        directories.append(path)
                        continue
                    if item is not None and not self.cancel():
                        self.origin = self.origins.get(path, "")
                        self.accept(path, item)
                except ValueError as exc:
                    self.result.skip(path, str(exc))
                except OSError:
                    self.result.skip(path, "Объект отсутствует, занят или недоступен")
                except Exception as exc:
                    self.result.skip(path, "Ошибка обработки · " + type(exc).__name__)
                finally:
                    # Future хранит результат, пока жив сам объект задания.
                    item = future = None
            for _, future in waiting:
                if future is not None:
                    future.cancel()
        self.cache.keys.clear()
        self.parent_names.cache_clear()
        self.excluded_parent.cache_clear()
        if self.clock.worker_seconds:
            self.result.read_groups = [
                dict(g, worker_seconds=round(g["worker_seconds"], 6)) for g in self.clock.groups
            ]
        self.result.hash_seconds = self.clock.total
        self.result.max_read_seconds = round(self.clock.longest, 6)
        self.result.slow_reads = self.clock.slow
        self.result.longest_size = self.clock.longest_size
        if self.trace:
            for name, reason in self.result.errors:
                row = self.trace.get(Path(name))
                if row and not row["sha256"]:
                    row["status"] = reason
            self.result.file_checks = list(self.trace.values())
        self.result.hash_worker_seconds = self.clock.worker_seconds
        self.result.stopped = self.cancel()
        return self.result

    def read_large(self, path):
        """Перепроверить путь и тип объекта перед последовательным чтением любого размера."""
        info = scan_info(path, self.parent_names)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Вместо файла обнаружен другой объект")
        return self.read_file(path, info)

    def match_file(self, f, size, data):
        """Передать движку файл целиком. При ограничении оставить подтверждённый хеш."""
        if size > YARA_LIMIT:
            return None, "Только SHA-256 · размер более 1 ГиБ"
        try:
            if data is not None:
                found = self.db.rules.match(data=data, timeout=3 if size <= LIMIT else 8)
            else:
                if size > MAP_GUARD and not bound_memory():
                    return None, "Только SHA-256 · Windows не подтвердила ограничение памяти"
                with mmap.mmap(f.fileno(), size, access=mmap.ACCESS_READ) as mapped:
                    found = self.db.rules.match(data=mapped, timeout=20 if size > MAP_GUARD else 8)
            return match_names(found), ""
        except (OSError, MemoryError, BufferError, ValueError, OverflowError, yara.Error) as exc:
            return None, "Только SHA-256 · ошибка YARA или отображения · " + type(exc).__name__

    def read_file(self, path, info):
        """Вычислить SHA-256 по открытому файлу и сверить идентификатор, длину и дату изменения."""
        if self.cancel():
            return None
        size = info.st_size
        signature = None
        incomplete = ""
        data = None
        with ExitStack() as stack:
            with self.clock.measure(size):
                f = stack.enter_context(path.open("rb", buffering=0))
                before = os.fstat(f.fileno())
                if not unchanged(info, before):
                    raise SourceChanged("Объект изменился")
                if size <= PARALLEL_LIMIT:
                    data = f.read(size + 1)
                    if len(data) != size:
                        raise SourceChanged("Объект изменился")
                    digest = sha256(data).hexdigest()
                    header = data[:8]
                else:
                    h = sha256()
                    header = b""
                    buf = BytesIO()
                    n = 0
                    retain = size <= LIMIT
                    while block := f.read(1024 * 1024):
                        if self.cancel():
                            return None
                        if not n:
                            header = block[: review.PREFIX]
                            if size <= ARCHIVE_LIMIT and archive_type(header, path):
                                retain = True
                        n += len(block)
                        if n > size:
                            raise SourceChanged("Объект изменился")
                        h.update(block)
                        if retain:
                            buf.write(block)
                    if n != size:
                        raise SourceChanged("Объект изменился")
                    digest = h.hexdigest()
                    if retain:
                        data = buf.getvalue()
                        del buf
            if self.cancel():
                return None
            eligible = digest not in self.hashes and digest not in self.db.hashes
            # Результаты для отображений файла и крупных буферов не кешируются.
            cacheable = eligible and data is not None and size <= LIMIT
            key = (size, digest)
            reused = cacheable and self.cache.seen(key)
            if eligible and not reused:
                signature, incomplete = self.match_file(f, size, data)
            if not unchanged(info, os.fstat(f.fileno())):
                raise SourceChanged("Объект изменился")
            if cacheable and not reused and not signature and not incomplete:
                self.cache.remember(key)
        # Не удерживать целый файл в очереди читателей, если нужен лишь заголовок.
        # Для совпадения сохраняем данные для энтропии, для ярлыка — для разбора LinkInfo.
        if (
            data is not None
            and size > review.PREFIX
            and eligible
            and not signature
            and path.suffix.lower() != ".lnk"
            and not archive_type(header, path)
        ):
            header, data = data[: review.PREFIX], None
        return size, data, header, digest, signature, incomplete, reused

    def accept(self, path, item):
        """Свести счётчики и проверить вложения последовательно с отдельным бюджетом на архив."""
        size, data, header, digest, signature, incomplete, reused = item
        self.result.reused_files += int(reused)
        self.result.processed_bytes += size
        self.result.hashed_bytes += size
        self.result.files_hashed += 1
        if self.trace and path in self.trace:
            status = "SHA-256 и YARA · совпадений нет"
            if digest in self.hashes:
                status = "Исключено по SHA-256"
            elif digest in self.db.hashes:
                status = "Совпадение по SHA-256 · YARA не применялась"
            elif incomplete:
                status = incomplete
            elif signature:
                status = "SHA-256 и YARA · совпадение YARA"
            self.trace[path].update(sha256=digest, status=status, size=size)
        group = self.clock.groups[band(size)]
        group["files"] += 1
        group["bytes"] += size
        if digest in self.hashes:
            self.result.skip(path, "Исключено по SHA-256")
            return
        warning = review.inspect(
            self.result, str(path), data if data is not None else header, digest
        )
        if warning and path in self.trace:
            self.trace[path]["review"] = warning
        if incomplete:
            self.result.hash_only += 1
            self.result.skip(path, incomplete)
        elif digest not in self.db.hashes:
            self.result.yara_files += 1
            self.result.max_yara_bytes = max(self.result.max_yara_bytes, size)
            self.result.extended_yara += int(size > MAP_GUARD)
        self.guard.remaining = decoder.TOTAL_SECONDS
        self.left = BUDGET
        self.entries = MAX_ENTRIES
        if not incomplete and size > LIMIT:
            self.result.large_scanned += 1
        if not incomplete:
            reference = self.check(str(path), data, digest, 0, signature)
            if reference and path in self.trace:
                self.trace[path]["status"] = "Эталон · подтверждены SHA-256 и набор совпадений YARA"
        elif data and archive_type(header, path):
            self.unpack(str(path), data, 0)
        if size > ARCHIVE_LIMIT and archive_type(header, path):
            self.result.archive_limited += 1
            self.result.container(archive_type(header, path))["limited"] += 1
            self.result.archive_skip(
                path, "Внешний архив проверен, содержимое не распаковано · свыше 64 МиБ"
            )

    def check(self, path, data, digest, depth, signature=None, *, member_name=None):
        """Оценить файловые сигнатуры и рекурсивно разобрать доступные вложения."""
        if digest in self.hashes:
            self.result.skip(path, "Исключено по SHA-256")
            return
        name = self.db.hashes.get(digest)
        method = "SHA-256"
        if depth:
            review.inspect(self.result, path, data, digest, member=True, member_name=member_name)
        if depth and not name:
            key = (len(data), digest)
            if self.cache.seen(key):
                self.result.reused_members += 1
                signature = None
            else:
                signature = match_names(self.db.rules.match(data=data, timeout=3))
                if not signature:
                    self.cache.remember(key)
        rules = [signature] if isinstance(signature, str) else (signature or ())
        reference = False
        if rules and not name:
            reference = review.reference(self.result, path, digest, rules)
            if not reference:
                name = next((r for r in rules if "PUA" not in r.split("_")), rules[0])
                method = "YARA"
        self.result.checked += 1
        if name:
            entropy = None
            if data and len(data) <= LIMIT:
                entropy = round(
                    -sum(
                        (n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()
                    ),
                    3,
                )
            if name.startswith("Talos."):
                source = "Cisco Talos · " + self.db.sources[digest]
                note = "Контрольная сумма встречается в отчёте Cisco Talos. Связь с инцидентом не доказывает вредоносность файла. Проверьте происхождение и цифровую подпись."
            elif name.startswith("EMBER.") and method == "SHA-256":
                source = self.db.sources[digest]
                note = "Хеш совпадает с файлом из выборки EMBER2024 с вредоносной меткой. Проверьте происхождение файла и подтвердите результат."
            elif name.startswith(("Test.", "Test_")):
                source = "EICAR" if name == "Test.EICAR" else "Учебный пример"
                note = "Обнаружен контрольный объект. Он предназначен для проверки сканера. Само совпадение не доказывает заражение."
            else:
                author = getattr(self.db, "rule_authors", {}).get(name)
                source = "ReversingLabs · YARA" if author == "ReversingLabs" else "YARA"
                if author and author != "ReversingLabs":
                    source += " · " + author
                note = "Содержимое соответствует правилу YARA. Проверьте происхождение объекта и подтвердите срабатывание перед удалением."
            category = review.category(name, method)
            note = review.explain(name, category, note)
            self.result.add_hit(
                Finding(
                    path,
                    name,
                    "Вложение" if depth else "Файл",
                    digest,
                    method,
                    note,
                    review.advice(name, method, category),
                    category=category,
                    rules=list(rules),
                    entropy=entropy,
                    source=source,
                    origin=self.origin,
                )
            )
        if data is not None:
            self.unpack(path, data, depth)
        return reference

    def unpack(self, path, data, depth):
        """Ограничить общий объём вложений, в том числе для крупного внешнего архива."""
        kind = archive_type(data, path)
        if not kind:
            return
        stats = self.result.container(kind)
        expanded = not depth and len(data) > LIMIT
        previous = self.result.members_checked
        skips = self.result.skipped
        if depth >= 5:
            stats["limited"] += 1
            self.result.archive_skip(path, "Достигнута глубина 5")
            return
        stream = (
            zip_members(data, self.cancel)
            if kind == "zip"
            else containers.members(data, kind, MAX_ENTRIES, MAX_DIRECTORY, self.cancel, self.guard)
        )
        available = RATIO * len(data)
        try:
            for title, size, blocks, method, independent in stream:
                if self.cancel():
                    return
                self.entries -= 1
                if self.entries < 0:
                    raise ValueError("Превышено число вложений.")
                if not isinstance(title, str) or not safe_member(title):
                    if not independent:
                        raise ValueError("Опасное имя вложения.")
                    self.result.archive_skip(
                        path, "Опасное имя вложения.", path + " → [имя отклонено]"
                    )
                    continue
                target = path + " → " + title
                if size is None or size < 0 or size > min(MEMBER_LIMIT, self.left, available):
                    if not independent:
                        raise ValueError("Превышены ограничения распаковки.")
                    self.result.archive_skip(path, "Превышены ограничения распаковки.", target)
                    continue
                # Резервируем объём до распаковки. Ошибка CRC не возвращает бюджет.
                self.left -= size
                available -= size
                try:
                    buf = BytesIO()
                    for block in blocks:
                        if self.cancel():
                            return
                        if buf.tell() + len(block) > size:
                            raise ValueError("Фактический размер превысил заявленный.")
                        buf.write(block)
                    if self.cancel():
                        return
                    if buf.tell() != size:
                        raise ValueError("Неполное вложение.")
                    content = buf.getvalue()
                    del buf
                    stats["members"] += 1
                    stats["bytes"] += size
                    self.result.members_checked += 1
                    methods = self.result.member_methods
                    methods[method] = methods.get(method, 0) + 1
                    self.check(
                        target, content, sha256(content).hexdigest(), depth + 1, member_name=title
                    )
                    del content
                    self.notify(target)
                except decoder.Cancelled:
                    return
                except ValueError as exc:
                    self.result.archive_skip(path, str(exc), target)
                    if not independent:
                        return
                except Exception as exc:
                    self.result.archive_skip(
                        path, "Не удалось прочитать вложение · " + type(exc).__name__, target
                    )
                    if not independent:
                        return
                finally:
                    blocks.close()
        except decoder.Cancelled:
            return
        except ValueError as exc:
            self.result.archive_skip(path, str(exc))
        except Exception as exc:
            self.result.archive_skip(path, "Не удалось прочитать архив · " + type(exc).__name__)
        finally:
            stream.close()
            if self.result.skipped > skips or self.cancel():
                stats["limited"] += 1
            if expanded:
                self.result.expanded_archives += 1
                self.result.expanded_members += self.result.members_checked - previous
                self.result.expanded_issues += self.result.skipped - skips
