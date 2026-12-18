"""Измерения процесса для карточки проверки и отчётов."""

import sys
import time
from contextlib import contextmanager
from threading import Event, Lock, Thread

import psutil

from . import memory

INTERVAL_MS = 500
GAP_SECONDS = 5


class ScanTiming:
    """Различать обновления окна, сообщения сканера и коррекции системных часов."""

    def __init__(self):
        """Создать счётчики для одной проверки без накопления путей и событий."""
        self.lock = Lock()
        self.start = None
        self.closed = False
        self.max_ui = self.max_progress = self.max_shift = 0.0
        self.gaps = self.progress_gaps = 0

    def begin(self):
        """Начать отсчёт в рабочем потоке непосредственно перед сканированием."""
        with self.lock:
            self.start = self.last_ui = self.last_progress = time.perf_counter()
            self.wall = time.time()

    def progress(self):
        """Отметить отправку сообщения до его постановки в очередь Qt."""
        with self.lock:
            now = time.perf_counter()
            idle = now - self.last_progress
            self.progress_gaps += int(idle >= GAP_SECONDS)
            self.max_progress = max(self.max_progress, idle)
            self.last_progress = now

    def _sample(self):
        """Измерить интервал целиком, не вычитая предполагаемые паузы из скорости."""
        now = time.perf_counter()
        gap = now - self.last_ui
        self.max_ui = max(self.max_ui, gap)
        self.gaps += int(gap >= GAP_SECONDS)
        self.last_ui = now
        elapsed = now - self.start
        self.max_shift = max(self.max_shift, abs(time.time() - self.wall - elapsed))
        return elapsed, now - self.last_progress

    def tick(self):
        """Обновить подпись, даже если сканер всё ещё читает один объект."""
        with self.lock:
            if self.start is None or self.closed:
                return ""
            elapsed, idle = self._sample()
            seconds = int(elapsed)
            if idle >= GAP_SECONDS:
                hint = f"Нет новых данных от сканера {elapsed_text(int(idle))}. Можно остановить проверку."
            elif self.gaps or self.max_shift >= GAP_SECONDS:
                hint = "Обнаружена задержка. Подробности будут в сводке F5."
            else:
                hint = "При остановке сохранится частичный отчёт."
            return f"Прошло {elapsed_text(seconds)}   ·   {hint}"

    def finish(self, result):
        """Включить крайние интервалы до первого и после последнего сообщения."""
        with self.lock:
            elapsed, idle = self._sample()
            self.closed = True
            result.elapsed = round(elapsed, 3)
            result.timing = {
                "interval_ms": INTERVAL_MS,
                "threshold_seconds": GAP_SECONDS,
                "ui_gaps": self.gaps,
                "progress_gaps": self.progress_gaps + int(idle >= GAP_SECONDS),
                "max_ui_seconds": round(self.max_ui, 6),
                "max_progress_seconds": round(max(self.max_progress, idle), 6),
                "max_shift_seconds": round(self.max_shift, 6),
                "warning": bool(self.gaps or self.max_shift >= GAP_SECONDS),
            }


def timing_lines(r):
    """Представить наблюдения без предположений о причинах пауз."""
    data = r.get("timing")
    if not data:
        return
    if data["warning"]:
        yield "Обнаружен перерыв в обновлении окна или сдвиг часов. Повторите замер скорости."
    if "progress_gaps" in data:
        yield (
            f"От {data['threshold_seconds']} с · без сообщений сканера — {data['progress_gaps']} "
            f"· долгих чтений с SHA-256 — {r.get('slow_reads', 0)}"
        )
    yield (
        f"Интервалы окна от {data['threshold_seconds']} с — {data['ui_gaps']} · "
        f"максимум — {duration(data['max_ui_seconds'])} · "
        f"расхождение часов — до {duration(data['max_shift_seconds'])}"
    )
    yield (
        f"Без сообщений сканера — до {duration(data['max_progress_seconds'])} · "
        f"одно чтение с SHA-256 — до {duration(r.get('max_read_seconds', 0))}"
    )


def processes():
    """Для сборки onefile учитывать загрузчик только при совпадении пути."""
    proc = psutil.Process()
    items = [proc]
    if getattr(sys, "frozen", False):
        try:
            parent = proc.parent()
            if parent and parent.exe() == proc.exe():
                items.append(parent)
        except (psutil.Error, OSError):
            return items
    return items


@contextmanager
def observe_memory(guard):
    """Суммировать текущие рабочие наборы на одном такте, включая короткие декодирования."""
    result = guard.result
    result.memory_limit = memory.TOTAL_LIMIT
    if getattr(sys, "frozen", False):
        try:
            result.main_quota = memory.WORKING_SET if memory.bound_memory() else -1
        except OSError:
            result.main_quota = -1
    stop = Event()
    lock = Lock()
    try:
        items = processes()
        if getattr(sys, "frozen", False) and len(items) != 2:
            result.memory_errors += 1
    except (psutil.Error, OSError):
        result.memory_errors += 1
        yield
        return

    def sample():
        """Отбрасывать неполную выборку целиком."""
        with lock:
            try:
                current = sum(p.memory_info().rss for p in items) + guard.working_set()
                result.sampled_peak = max(result.sampled_peak, current)
                result.memory_samples += 1
            except (psutil.Error, OSError, AttributeError):
                result.memory_errors += 1

    def poll():
        """Остановить опрос сразу после окончания сеанса."""
        while not stop.wait(0.1):
            sample()

    worker = Thread(target=poll, name="VerdictMemory", daemon=True)
    sample()
    try:
        worker.start()
    except RuntimeError:
        result.memory_errors += 1
        yield
        return
    guard.observe = sample
    try:
        yield
    finally:
        guard.observe = None
        stop.set()
        worker.join()
        sample()


def outcome(r):
    """Различать остановку, завершение с ограничениями и обычное завершение."""
    if r.get("stopped"):
        return "Остановлено"
    return "Завершено с ограничениями" if r.get("skipped") else "Завершено"


def file_lines(r):
    """Сводить только явно выбранные файлы. Вложения учитываются отдельно."""
    yield "Результат относится к самому файлу. Вложения и ограничения указаны отдельно."
    for row in r["file_checks"]:
        yield row["path"]
        yield row["status"]
        if row.get("review"):
            yield "На проверку · " + row["review"]
        if row["sha256"]:
            yield f"{row['size']} Б · SHA-256 {row['sha256']}"
    if r.get("trace_omitted"):
        yield f"Показаны первые 32 цели. За пределами списка — {r['trace_omitted']}."


def ready():
    """Время от создания процесса Windows до готовности главного окна."""
    return round(max(0, time.time() - min(p.create_time() for p in processes())), 3)


def memory_status(result):
    """Отличать наблюдаемое превышение от несовпадающих по времени пиков процессов."""
    limit = result.memory_limit
    if not limit:
        return ""
    if result.sampled_peak > limit:
        return "exceeded"
    if (
        not result.memory_samples
        or result.memory_errors
        or result.decoder_unmeasured
        or result.peak_bytes < result.sampled_peak
        or not result.peak_bytes
    ):
        return "incomplete"
    return "within" if result.peak_bytes <= limit else "uncertain"


def finish(result, startup):
    """Верхняя оценка памяти по пикам рабочих наборов за время работы процессов."""
    result.startup_seconds = startup
    try:
        items = processes()
        if getattr(sys, "frozen", False) and len(items) != 2:
            result.memory_errors += 1
        result.peak_bytes = result.decoder_peak + sum(p.memory_info().peak_wset for p in items)
    except (psutil.Error, OSError, AttributeError):
        result.details.append("Недоступен пик рабочего набора.")
    result.memory_status = memory_status(result)
    if result.hash_seconds:
        result.hash_mbps = round(result.hashed_bytes / result.hash_seconds / 1_000_000, 2)
    result.hash_seconds = round(result.hash_seconds, 6)
    result.hash_worker_seconds = round(result.hash_worker_seconds, 6)


def volume(size):
    """Показывать очень малые объёмы без округления до нуля."""
    return f"{size} Б" if 0 < size < 10000 else f"{size / 1e6:.2f} МБ"


def elapsed_text(seconds):
    """Формат для человека. Округление до десятых предшествует переносу в минуты и часы."""
    tenths = round(max(0, seconds) * 10)
    if seconds > 0 and not tenths:
        return "менее 0,1 с"
    minutes, rest = divmod(tenths, 600)
    hours, minutes = divmod(minutes, 60)
    if not hours and not minutes:
        return (f"{rest / 10:g} с").replace(".", ",")
    tail = f"{rest // 10:02d}" + (f",{rest % 10}" if rest % 10 else "")
    prefix = f"{hours} ч {minutes:02d}" if hours else str(minutes)
    return f"{prefix} мин {tail} с"


def duration(seconds):
    """Показывать малые интервалы в миллисекундах."""
    if seconds >= 60:
        return elapsed_text(seconds)
    if 0 < seconds < 0.000001:
        return "< 0.001 мс"
    return f"{seconds * 1000:.3f} мс" if 0 < seconds < 0.001 else f"{seconds:.3f} с"


def lines(r):
    """Общие подписи для окна и HTML. Старые отчёты остаются читаемыми."""
    values = list(timing_lines(r))
    if r.get("auto_analysis"):
        from .analysis import auto_summary

        stats = r["auto_analysis"]
        values.insert(0, auto_summary(stats) + f" · {stats['elapsed_ms']} мс")
    if r.get("info_count"):
        kinds = r["info_kinds"]
        values.append(
            f"Справочно — {r['info_count']} · эталонных материалов {kinds.get('reference', 0)} · ярлыков недавних документов {kinds.get('recent', 0)} · сохранено {len(r['infos'])}."
        )
    if r.get("review_count"):
        values.insert(
            0,
            f"На проверку — {r['review_count']} · сохранено {len(r['reviews'])}. Проверьте назначение и источник объектов. Заражение не подтверждено.",
        )
    if r.get("reused_files") or r.get("reused_members"):
        values.append(
            f"Повторно использован результат YARA по SHA-256 · файлов {r['reused_files']} · вложений {r['reused_members']}. Все копии прочитаны."
        )
    if r.get("slow_reads") and "longest_size" in r:
        values.append(
            f"Размер файла при самом долгом чтении — {volume(r['longest_size'])}. Паузы сообщений могут совпадать с чтениями."
        )
    if r.get("memory_limit"):
        statuses = {
            "within": "Сумма пиков в пределах лимита.",
            "exceeded": "Зафиксировано превышение при одновременном замере.",
            "uncertain": "Сумма пиков выше лимита. Одновременное превышение не зафиксировано.",
            "incomplete": "Недостаточно данных для оценки.",
        }
        note = statuses.get(r.get("memory_status"), "Оценка не завершена.")
        values.append(f"ОЗУ · лимит {r['memory_limit'] / 1e6:g} МБ. {note}")
        if r.get("main_quota", 0) > 0:
            values.append(
                f"Рабочий набор основного процесса ограничен до {r['main_quota'] / 2**20:g} МиБ."
            )
        elif r.get("main_quota") == -1:
            values.append("Windows не подтвердила ограничение рабочего набора основного процесса.")
    if r.get("memory_samples"):
        values.append(
            f"Память при проверке · максимум по {r['memory_samples']} замерам — {r['sampled_peak'] / 1e6:.1f} МБ. Шаг около 100 мс, краткие пики возможны между замерами."
        )
    if r.get("memory_errors"):
        values.append(f"Неполные измерения памяти — {r['memory_errors']}.")
    if r.get("files_hashed"):
        values.append(
            f"Файлов с SHA-256 — {r['files_hashed']} · из них с YARA — {r.get('yara_files', 0)}"
        )
        values.append(
            f"Чтение и SHA-256 — {r.get('hash_mbps', 0):.2f} МБ/с · {volume(r.get('hashed_bytes', 0))} за {duration(r.get('hash_seconds', 0))}"
        )
    if r.get("hash_worker_seconds"):
        values.append(
            f"Суммарное время чтения по потокам — {duration(r['hash_worker_seconds'])} · Вложений прочитано — {r.get('members_checked', 0)}"
        )
    if r.get("archives_seen"):
        mark = "≥ " if r.get("archive_overflow") else ""
        values.append(
            f"Архивов — {r['archives_seen']} · с ограничениями — {mark}{len(r['archive_issues'])} · пропущено вложений — {r['members_skipped']}"
        )
        if r.get("member_methods"):
            values.append(
                "Прочитано по форматам · "
                + " · ".join(
                    f"{kind} — {n}"
                    for kind, n in sorted(r["member_methods"].items(), key=lambda item: -item[1])
                )
            )
    if "extended_yara" in r and r.get("yara_files"):
        values.append(
            f"YARA свыше 128 МиБ — {r['extended_yara']} · наибольший файл YARA — {r['max_yara_bytes'] / 2**20:.2f} МиБ"
        )
    if r.get("expanded_archives"):
        values.append(
            f"Архивы свыше 16 МиБ · открытие — {r['expanded_archives']} · вложений прочитано — {r['expanded_members']} · ограничений — {r['expanded_issues']}"
        )
    if r.get("retries"):
        values.append(
            f"Повторное чтение после изменения · успешно — {r['retry_success']} из {r['retries']}"
        )
    if r.get("decoder_runs"):
        values.append(
            f"Процессы декодирования — {r['decoder_runs']} · превышений времени — {r['decoder_timeouts']} · пик — {r['decoder_peak'] / 1e6:.1f} МБ"
        )
        if r.get("decoder_quota"):
            values.append(
                f"Одновременно запущено до {r['decoder_depth']} декодеров · сумма лимитов их рабочих наборов до {r['decoder_quota'] / 2**20:g} МиБ."
            )
        if r.get("decoder_unmeasured"):
            values.append("Для части процессов декодирования недоступны данные о памяти.")
    if r.get("peak_bytes"):
        label = (
            "Сумма пиков процессов с запуска" if "memory_samples" in r else "Пик памяти с запуска"
        )
        values.append(f"{label} — до {r['peak_bytes'] / 1e6:.1f} МБ")
    if r.get("startup_seconds"):
        values.append(f"Запуск до готовности окна — {r['startup_seconds']:.2f} с")
    return values


PROFILE_HEADERS = ("Размер файла", "Попытки", "Файлы", "МБ", "Время, с", "Доля времени")
PROFILE_NOTE = (
    "Время включает открытие, чтение и SHA-256. В этой таблице время всех потоков "
    "складывается, поэтому сумма может быть больше длительности проверки. "
    "Попытки включают повторы и ошибки. Объём и число файлов учитывают принятые "
    "результаты без вложений. Верхняя граница каждого диапазона включена."
)


def profile(r):
    """Строки для окна и HTML. Доля относится к сумме времени по всем потокам."""
    groups = r.get("read_groups", [])
    total = sum(group["worker_seconds"] for group in groups)
    for group in groups:
        sec = group["worker_seconds"]
        percent = 100 * sec / total if total else 0
        yield (
            group["label"],
            f"{group['attempts']:,}".replace(",", " "),
            f"{group['files']:,}".replace(",", " "),
            "< 0.01" if 0 < group["bytes"] < 10000 else f"{group['bytes'] / 1e6:.2f}",
            "< 0.001" if 0 < sec < 0.001 else f"{sec:.3f}",
            f"{percent:.1f} %",
        )


FORMAT_HEADERS = ("Формат", "Архивы", "С ограничениями", "Вложения", "Объём")
FORMAT_NOTE = (
    "Каждое вложение относится к своему архиву. Объём включает распакованные данные "
    "на каждом уровне. Если вложенный архив не удалось проверить полностью, "
    "ограничение учитывается и у родительского архива."
)


def formats(r):
    """Подготовить строки для окна и HTML без повторного чтения исходных файлов."""
    for kind, title in (("zip", "ZIP"), ("7zip", "7z"), ("rar", "RAR")):
        stat = r.get("archive_formats", {}).get(kind)
        if stat:
            yield (
                title,
                str(stat["seen"]),
                str(stat["limited"]),
                str(stat["members"]),
                volume(stat["bytes"]),
            )
