"""Ограниченный процесс декодирования. Обмен только блоками фиксированного размера."""

import ctypes
import mmap
import os
import re
import secrets
import struct
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Lock

import win32api
import win32con
import win32event as events
import win32job as jobs
import win32process as process

from . import memory

CHUNK = 65536
MAX_INPUT = 64 * 1024**2
MEMORY = 192 * 1024**2
SECONDS = 15
TOTAL_SECONDS = 45
CHANNEL = "VERDICT_PRIVATE_DECODER"
HEADER = struct.Struct("<cIQ")
CAPACITY = HEADER.size + CHUNK
ABORT = "Процесс декодирования остановился до завершения проверки."
TIMEOUT = "Истекло время ожидания декодера архива."
NO_MEMORY = "Недостаточно памяти для декодирования архива."
PROTOCOL = "Неверный ответ декодера архива."


class Cancelled(Exception):
    """Оператор остановил проверку при ожидании декодера."""


def put(box, tag, data=b"", value=0):
    """Передать одну команду, запись каталога или порцию данных."""
    if len(data) > CHUNK:
        raise ValueError(PROTOCOL)
    HEADER.pack_into(box, 0, tag, len(data), value)
    box[HEADER.size : HEADER.size + len(data)] = data


def get(box):
    """Зафиксировать копию ответа в локальной памяти до разбора полей."""
    tag, size, value = HEADER.unpack(box[: HEADER.size])
    if size > CHUNK:
        raise ValueError(PROTOCOL)
    return tag, box[HEADER.size : HEADER.size + size], value


def worker(name):
    """Открыть только существующие события. Адреса объектов не передаются декодеру."""
    from .containers import native

    with ExitStack() as stack:
        request = events.OpenEvent(win32con.SYNCHRONIZE, False, name + "-in")
        stack.callback(request.Close)
        reply = events.OpenEvent(events.EVENT_MODIFY_STATE, False, name + "-out")
        stack.callback(reply.Close)
        box = stack.enter_context(mmap.mmap(-1, CAPACITY, tagname=name))
        stream = blocks = None
        pos = 0
        try:
            while events.WaitForSingleObject(request, events.INFINITE) == events.WAIT_OBJECT_0:
                tag, data, value = get(box)
                if tag == b"I" and data in (b"7zip", b"rar", b"rar5") and 0 < value <= MAX_INPUT:
                    kind = data.decode("ascii")
                    raw = ctypes.create_string_buffer(value)
                    put(box, b"K")
                elif tag == b"D" and pos + len(data) <= len(raw):
                    ctypes.memmove(ctypes.addressof(raw) + pos, data, len(data))
                    pos += len(data)
                    put(box, b"K")
                elif tag == b"N" and pos == len(raw) and blocks is None:
                    if stream is None:
                        stream = native(raw, kind, value, lambda: False)
                        stack.callback(stream.close)
                    entry = next(stream, None)
                    if entry is None:
                        put(box, b"E")
                        break
                    title, size, blocks = entry
                    if not isinstance(size, int) or size < 0 or len(title) > 4096:
                        raise ValueError("Недопустимый размер или имя вложения.")
                    put(box, b"H", title.encode("utf-8"), size)
                elif tag == b"B" and blocks is not None:
                    piece = next(blocks, None)
                    if piece is None:
                        blocks = None
                        put(box, b"Z")
                    else:
                        put(box, b"B", piece)
                else:
                    raise ValueError(PROTOCOL)
                events.SetEvent(reply)
        except MemoryError:
            put(box, b"M")
        except ValueError as exc:
            put(box, b"X", str(exc).encode("utf-8")[:1024])
        except Exception:
            put(box, b"X", ABORT.encode("utf-8"))
        events.SetEvent(reply)
        events.WaitForSingleObject(request, 5000)


def internal():
    """Ветвь дочернего процесса до загрузки Qt, базы и журнала."""
    name = os.environ.pop(CHANNEL, None)
    if name is None:
        return False
    if re.fullmatch(r"Local\\Verdict-[a-f0-9]{48}", name):
        win32api.SetErrorMode(3)
        worker(name)
    return True


def command():
    """Запуск того же приложения. В среде разработки указать исходный файл окна."""
    app = sys.executable
    env = os.environ.copy()
    env.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
    if getattr(sys, "frozen", False):
        line = f'"{app}"'
    else:
        app = sys._base_executable
        env["__PYVENV_LAUNCHER__"] = sys.executable
        line = f'"{app}"'
        line += f' "{Path(__file__).resolve().parents[1] / "Verdict.pyw"}"'
    return app, line, env


def job():
    """Установить общий предел выделенной памяти всех одновременно вложенных декодеров."""
    obj = jobs.CreateJobObject(None, "")
    category = jobs.JobObjectExtendedLimitInformation
    try:
        info = jobs.QueryInformationJobObject(obj, category)
        flags = (
            jobs.JOB_OBJECT_LIMIT_JOB_MEMORY
            | jobs.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | jobs.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | jobs.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        )
        info["BasicLimitInformation"].update(LimitFlags=flags, ActiveProcessLimit=5)
        info["JobMemoryLimit"] = MEMORY
        jobs.SetInformationJobObject(obj, category, info)
        saved = jobs.QueryInformationJobObject(obj, category)
        if (
            saved["JobMemoryLimit"] != MEMORY
            or saved["BasicLimitInformation"]["LimitFlags"] & flags != flags
        ):
            raise ValueError("Windows не подтвердила ограничения декодера.")
        return obj
    except Exception:
        obj.Close()
        raise


class Guard:
    """Общая квота цепочки архивов и учёт пиков только одновременно живых процессов."""

    def __init__(self, result):
        """Привязать счётчики к одному сеансу проверки."""
        self.result = result
        self.active = []
        self.lock = Lock()
        self.observe = None
        self.group = None
        self.remaining = TOTAL_SECONDS

    def working_set(self):
        """Считать резидентную память до закрытия дескрипторов дочерних процессов."""
        with self.lock:
            try:
                return sum(process.GetProcessMemoryInfo(h)["WorkingSetSize"] for h in self.active)
            except win32api.error as exc:
                raise OSError("Недоступен рабочий набор декодера") from exc

    def unregister(self):
        """Убрать процесс из выборки перед освобождением дескриптора."""
        with self.lock:
            self.active.pop()

    def measure(self):
        """Суммировать пиковые рабочие наборы на текущей глубине вложения."""
        try:
            if self.observe:
                self.observe()
            peak = sum(process.GetProcessMemoryInfo(h)["PeakWorkingSetSize"] for h in self.active)
            self.result.decoder_peak = max(self.result.decoder_peak, peak)
        except win32api.error:
            self.result.decoder_unmeasured = True

    @contextmanager
    def child(self, name, request):
        """До первого выполнения кода включить процесс в задание Windows."""
        with ExitStack() as stack:
            if not self.active:
                try:
                    self.group = job()
                except win32api.error as exc:
                    raise ValueError("Windows не применила ограничения декодера.") from exc
                stack.callback(self.group.Close)
            app, line, env = command()
            handle, thread, _, _ = process.CreateProcess(
                app,
                line,
                None,
                None,
                False,
                process.CREATE_SUSPENDED | process.CREATE_NO_WINDOW,
                {**env, CHANNEL: name},
                str(Path(sys.executable).parent),
                process.STARTUPINFO(),
            )
            stack.callback(handle.Close)
            stack.callback(thread.Close)
            try:
                try:
                    jobs.AssignProcessToJobObject(self.group, handle)
                except win32api.error as exc:
                    raise ValueError("Windows не включила декодер в задание.") from exc
                try:
                    depth = len(self.active)
                    if depth >= len(memory.DECODER_SETS) or not memory.bound_memory(
                        int(handle), memory.DECODER_SETS[depth]
                    ):
                        raise ValueError("Windows не подтвердила лимит рабочего набора декодера.")
                except OSError as exc:
                    raise ValueError(
                        "Windows не применила лимит рабочего набора декодера."
                    ) from exc
                with self.lock:
                    self.active.append(handle)
                self.result.decoder_depth = max(self.result.decoder_depth, depth + 1)
                self.result.decoder_quota = sum(memory.DECODER_SETS[: self.result.decoder_depth])
                stack.callback(self.unregister)
                self.result.decoder_runs += 1
                process.ResumeThread(thread)
                yield handle
                self.measure()
                events.SetEvent(request)
                events.WaitForSingleObject(handle, 300)
            finally:
                if events.WaitForSingleObject(handle, 0) == events.WAIT_TIMEOUT:
                    self.measure()
                    try:
                        win32api.TerminateProcess(handle, 1)
                    except win32api.error:
                        if events.WaitForSingleObject(handle, 0) == events.WAIT_TIMEOUT:
                            raise
                if events.WaitForSingleObject(handle, 2000) != events.WAIT_OBJECT_0:
                    raise ValueError("Windows не подтвердила остановку декодера.")


def records(call, count):
    """Принимать содержимое только по запросу сканера после проверки имени и размера."""

    def chunks():
        """Выдать не более одного блока на запрос."""
        while True:
            tag, data, _ = call(b"B")
            if tag == b"Z" and not data:
                return
            if tag != b"B" or not data:
                raise ValueError(PROTOCOL)
            yield data

    for index in range(count + 1):
        tag, data, size = call(b"N", b"", count)
        if tag == b"E" and not data:
            return
        if tag != b"H" or index == count or not 0 < len(data) <= 16384:
            raise ValueError(PROTOCOL)
        yield data.decode("utf-8"), size, chunks()


def decoded(data, kind, count, cancel, guard):
    """Ожидать только в пределах бюджета. Не учитывать время YARA и вложенных проверок."""
    if not 0 < len(data) <= MAX_INPUT or not 0 <= count <= 8192:
        raise ValueError("Недопустимые границы архива.")
    if guard.remaining <= 0:
        raise ValueError("Исчерпан общий лимит времени декодеров внешнего архива.")
    name = "Local\\Verdict-" + secrets.token_hex(24)
    with ExitStack() as stack:
        request = events.CreateEvent(None, False, False, name + "-in")
        stack.callback(request.Close)
        reply = events.CreateEvent(None, False, False, name + "-out")
        stack.callback(reply.Close)
        box = stack.enter_context(mmap.mmap(-1, CAPACITY, tagname=name))
        handle = stack.enter_context(guard.child(name, request))
        left = SECONDS

        def call(tag, payload=b"", number=0):
            """Прервать ожидание при отмене, тайм-ауте или выходе процесса."""
            nonlocal left
            start = time.monotonic()
            put(box, tag, payload, number)
            events.SetEvent(request)
            try:
                while True:
                    if cancel():
                        raise Cancelled
                    remain = min(left, guard.remaining) - (time.monotonic() - start)
                    if remain <= 0:
                        guard.result.decoder_timeouts += 1
                        raise ValueError(TIMEOUT)
                    status = events.WaitForMultipleObjects(
                        [reply, handle], False, min(50, max(1, int(remain * 1000)))
                    )
                    if status == events.WAIT_OBJECT_0:
                        break
                    if status != events.WAIT_TIMEOUT:
                        guard.result.decoder_unmeasured = True
                        raise ValueError(ABORT)
                code, block, size = get(box)
                if code == b"M":
                    raise ValueError(NO_MEMORY)
                if code == b"X":
                    raise ValueError(block[:1024].decode("utf-8", "replace") or ABORT)
                return code, block, size
            finally:
                elapsed = time.monotonic() - start
                left -= elapsed
                guard.remaining -= elapsed

        if call(b"I", kind.encode("ascii"), len(data))[0] != b"K":
            raise ValueError(PROTOCOL)
        for pos in range(0, len(data), CHUNK):
            if call(b"D", data[pos : pos + CHUNK])[0] != b"K":
                raise ValueError(PROTOCOL)
        yield from records(call, count)
