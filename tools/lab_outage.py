"""Испытания заполнения отдельного VHD и потери питания только в связанном клоне Lab."""

import ctypes
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import win32api
import win32crypt
import win32file

from tools.lab_reports import require, review
from verdict import VERSION, ledger, metrics, storage, vault
from verdict.samples import demo_catalog, examples
from verdict.scan import Scanner, local

MACHINE = UUID("b94c20e9-d3ad-48e8-8aed-dcf59403ae44")
TITLE = "Вердикт-СВМ " + VERSION + " · отказоустойчивость"
WORK = Path.home() / "Documents" / "TrialPower12"
VOLUME = Path("R:/")
STEP = "Старт"


def on_clone():
    """Проверить аппаратный UUID клона из SMBIOS до любых действий."""
    if not (
        os.name == "nt"
        and getattr(sys, "frozen", False)
        and Path.home() == Path("C:/Users/Lab")
        and ctypes.windll.kernel32.GetDriveTypeW(Path(sys.executable).anchor) == 5
    ):
        return False
    read = ctypes.windll.kernel32.GetSystemFirmwareTable
    raw = ctypes.create_string_buffer(1024 * 1024)
    size = read(0x52534D42, 0, raw, len(raw))
    return 0 < size <= len(raw) and any(
        value in raw.raw[:size] for value in (MACHINE.bytes, MACHINE.bytes_le)
    )


def message(text, flags=0):
    """Показать контрольную точку без раскрытия пароля."""
    return ctypes.windll.user32.MessageBoxW(None, text, TITLE, flags)


def specimen(folder):
    """Создать учебный сеанс и один безвредный файл с ожидаемым обнаружением."""
    s = storage.Storage(folder)
    db = demo_catalog()
    src = examples(s.lab) / "Контроль.txt"
    result = Scanner(db).run([src])
    metrics.finish(result, 0)
    doc = s.finish(db, "Учебный пример", [src], storage.stamp(), result)
    return s, src, doc, doc["result"]["hits"][0]


def diskpart(folder, commands):
    """Управлять исключительно новым VHD в одноразовой папке клона, без выбора по номеру."""
    script = folder / ("task-" + secrets.token_hex(4) + ".txt")
    script.write_text("\n".join(commands) + "\n", encoding="ascii")
    result = subprocess.run(
        [str(Path(win32api.GetSystemDirectory()) / "diskpart.exe"), "/s", str(script)],
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=120,
        capture_output=True,
    )
    require(result.returncode == 0, "DiskPart · " + str(result.returncode))


def exercise_space():
    """Заполнить до ошибки только проверенный одноразовый том NTFS на 96 МиБ."""
    global STEP
    require(ctypes.windll.shell32.IsUserAnAdmin(), "Нужны повышенные права в клоне")
    require(not win32api.GetLogicalDrives() & (1 << 17), "Буква R занята")
    local(Path.home() / "Documents")
    require(shutil.disk_usage(Path.home()).free > 512 * 1024**2, "Мало места в клоне")
    folder = Path(tempfile.mkdtemp(prefix="Trial12-", dir=Path.home() / "Documents"))
    local(folder)
    image = folder / "empty.vhd"
    label = "Trial" + secrets.token_hex(4)
    STEP = "Подготовка VHD"
    diskpart(
        folder,
        [
            f'create vdisk file="{image}" type=fixed maximum=96',
            f'select vdisk file="{image}"',
            "attach vdisk",
            "create partition primary",
            f"format fs=ntfs quick label={label}",
            "assign letter=R",
        ],
    )
    try:
        info = win32api.GetVolumeInformation(str(VOLUME))
        require(info[0] == label and info[-1] == "NTFS", "Не совпали метка или ФС")
        total = shutil.disk_usage(VOLUME).total
        require(50 * 1024**2 < total <= 96 * 1024**2, "Размер тома")
        STEP = "Начальный отчёт"
        s, src, doc, hit = specimen(VOLUME / "Trial")
        try:
            pw = secrets.token_hex(16)
            job_id = doc["id"]
            original = src.read_bytes()
            doc["result"]["details"].append("Х" * 32768)
            with s.con:
                s.stage(doc)
            second = dict(doc, id="f" * 24)
            second["result"] = dict(doc["result"], details=["А" * 256000])
            STEP = "Заполнение VHD"
            pad = VOLUME / "trial.bin"
            with pad.open("xb", buffering=0) as f:
                for size in (1048576, 4096):
                    for _ in range(260):
                        try:
                            require(f.write(bytes(size)) == size, "Неполная запись заполнителя")
                        except OSError as exc:
                            require(
                                exc.errno == 28 or getattr(exc, "winerror", None) == 112,
                                "Ошибка заполнения",
                            )
                            break
                os.fsync(f.fileno())
            free = shutil.disk_usage(VOLUME).free
            require(free < 4096, "Том не заполнен")
            STEP = "Перенос при нехватке места"
            try:
                vault.isolate(s, doc, hit, pw)
                raise ValueError("Перенос не остановлен")
            except ValueError as exc:
                require(str(exc) == storage.SPACE, "Отказ ожидался до переноса")
            require(
                src.read_bytes() == original and not ledger.pending(s) and not vault.entries(s),
                "Исходник",
            )
            STEP = "Экспорт при заполнении"
            require(s.retry_exports() == 1, "Не сохранена очередь")
            STEP = "Отказ SQLite"
            try:
                s.commit_report(second)
                raise ValueError("SQLite приняла запись")
            except sqlite3.Error as exc:
                code = exc.sqlite_errorname
            require(s.history() == [job_id] and s.valid(), "Откат сеанса")
            STEP = "Повтор после освобождения места"
            with pad.open("r+b", buffering=0) as fill:
                fill.truncate(0)
                os.fsync(fill.fileno())
            for _delay in range(150):
                if shutil.disk_usage(VOLUME).free >= 4 * 1024**2:
                    break
                time.sleep(0.1)
            released = shutil.disk_usage(VOLUME).free
            STEP = f"Повтор сеанса · свободно {released} Б"
            require(released >= 4 * 1024**2, "Ожидание освобождения файла")
            s.commit_report(second)
            STEP = "Повтор экспорта"
            require(s.retry_exports() == 0 and len(s.history()) == 2, "Повтор сеанса")
            STEP = "Повтор переноса"
            uid = vault.isolate(s, doc, hit, pw)
            STEP = "Повтор возврата"
            vault.release(s, uid, pw)
            require(src.read_bytes() == original and not vault.entries(s), "Возврат исходника")
        finally:
            s.close()
        STEP = "Итоговая сверка"
        review(s.root)
    finally:
        STEP += " · отключение VHD"
        diskpart(folder, [f'select vdisk file="{image}"', "detach vdisk"])
    message(
        f"Отдельный VHD · NTFS · 96 МиБ · свободно {free} Б\nПеренос остановлен до изменения исходника.\nЭкспорт отложен · ошибка записи базы {code}\n\nСвободно после усечения {released} Б · записаны 2 сеанса.\nПеренос и возврат текста проверены побайтово.\nSQLite, события, HTML и JSON согласованы.\nВременный VHD отсоединён."
    )


def prepare_power():
    """Прервать перенос до обновления индекса, затем дождаться остановки отдельной ВМ."""
    global STEP
    STEP = "Подготовка каталогов"
    local(WORK.parent)
    WORK.mkdir()
    pw = secrets.token_hex(16)
    with (WORK / "code.bin").open("xb") as f:
        f.write(win32crypt.CryptProtectData(pw.encode(), "Trial12", None, None, None, 1))
        f.flush()
        os.fsync(f.fileno())
    STEP = "Перенос"
    s, p, doc, hit = specimen(WORK / "Put")
    try:
        with patch.object(ledger, "complete", side_effect=InterruptedError):
            vault.isolate(s, doc, hit, pw)
    except InterruptedError:
        require(not p.exists() and ledger.pending(s) and not vault.entries(s), "Точка переноса")
    else:
        raise ValueError("Нет остановки после переноса")
    STEP = "Перезапись"
    e, _, report, entry = specimen(WORK / "Erase")
    uid = vault.isolate(e, report, entry, pw)
    original = vault.zero_block

    def stop_after_first(handle, size):
        """Приостановить реальную запись после первого блока и сброса буферов."""
        original(handle, size)
        win32file.FlushFileBuffers(handle)
        require(ledger.pending(e)[0]["op"] == "erase" and size == 32, "Граница блока")
        message(
            "Клон Verdict-Fault12 · контрольная точка\n\n1. Перенос · VQR записан, индекс ещё не обновлён.\n2. Удаление · обнулены первые 32 из 64 байт VQR.\n\nОжидание отключения питания копии ВМ.\nОК — отменить опыт и прервать запись."
        )
        raise InterruptedError

    with patch.object(vault, "zero_block", stop_after_first):
        vault.release(e, uid, pw, delete=True)


def after_power():
    """Проверить промежуточные файлы до их сверки, затем подтвердить результат."""
    global STEP
    local(WORK)
    local(WORK / "code.bin")
    pw = win32crypt.CryptUnprotectData((WORK / "code.bin").read_bytes(), None, None, None, 1)[
        1
    ].decode()
    for folder, op in (("Put", "put"), ("Erase", "erase")):
        STEP = "Повторное открытие · " + folder
        s = storage.Storage(WORK / folder)
        try:
            item = ledger.pending(s)
            require(item and item[0]["op"] == op, "Не найдено задание")
            job = item[0]
            uid = job["meta"]["id"]
            target = s.demo_vault / (uid + ".vqr")
            raw = target.read_bytes()
            require(len(raw) == 64 and not Path(job["meta"]["path"]).exists(), "Исходное состояние")
            if op == "erase":
                require(
                    raw[:32] == bytes(32) and any(raw[32:]) and ledger.interrupted_erase(raw, job),
                    "Блоки VQR",
                )
            else:
                require(not vault.entries(s), "Индекс до сверки")
            STEP = "Сверка · " + folder
            vault.reconcile(s, pw, job)
            if op == "put":
                require(vault.verify_entry(s, uid, pw)["digest"] == job["meta"]["digest"], "Хеш")
                vault.release(s, uid, pw)
                require(
                    Path(job["meta"]["path"]).read_bytes() == vault.ALLOWED["Контроль.txt"],
                    "Учебный текст",
                )
            require(
                not target.exists()
                and not vault.entries(s)
                and not ledger.pending(s)
                and s.valid(),
                "Итоговый индекс",
            )
            action = s.read(job["meta"]["scan"])["result"]["hits"][0]["action"]
            require(
                action == ("Восстановлено" if op == "put" else "Удалено из карантина"),
                "Итоговое решение",
            )
        finally:
            s.close()
        review(s.root)
    message(
        "После отключения питания клона · 2 из 2\n\nПеренос · индекс восстановлен, имитовставка и хеш верны.\nИсходный текст возвращён и совпал побайтово.\nУдаление · подтверждена граница 32 из 64 байт.\nОбнуление завершено, контейнер удалён.\n\nОбе базы SQLite, журналы и отчёты согласованы.\nНезавершённых заданий нет."
    )


def main():
    """Только отдельная оконная испытательная утилита с DVD клона."""
    if not on_clone():
        message("Опыты запрещены вне выделенного клона Lab.")
        return
    try:
        choice = message(
            "Да — испытание заполнения нового VHD на 96 МиБ.\nНет — опыт с отключением питания клона.\nОтмена — выйти.",
            3,
        )
        if choice == 6:
            exercise_space()
        elif choice == 7:
            if WORK.exists():
                if (
                    message(
                        "Проверить предыдущие операции и завершить подтверждённое удаление учебного VQR?",
                        4,
                    )
                    == 6
                ):
                    after_power()
            else:
                prepare_power()
    except Exception as exc:
        message(STEP + " · " + type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__":
    main()
