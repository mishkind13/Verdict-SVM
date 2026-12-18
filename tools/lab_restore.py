"""Проверка обрыва восстановления и экспорта только в клоне Verdict-Low13."""

import ctypes
import os
import secrets
import shutil
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import win32api
import win32crypt

from tools import lab_outage as lab
from tools.lab_reports import require, review
from verdict import ledger, metrics, storage, vault
from verdict.samples import demo_catalog
from verdict.scan import Scanner, local

WORK = Path.home() / "Documents" / "TrialReturn13"
IMAGE = WORK / "new.vhd"
VOL = Path("R:/")
FILE = VOL / "Neutral.txt"
TEXT = b"Verdict training text for storage checks."
LABEL = "TrialReturn13"


def attach(new):
    """Создать новый VHD или снова подключить его без форматирования."""
    require(not win32api.GetLogicalDrives() & (1 << 17), "Буква R занята")
    select = [f'select vdisk file="{IMAGE}"', "attach vdisk"]
    if new:
        require(
            not IMAGE.exists() and shutil.disk_usage(WORK).free > 512 * 1024**2, "Место для VHD"
        )
        commands = [
            f'create vdisk file="{IMAGE}" type=fixed maximum=96',
            *select,
            "create partition primary",
            f"format fs=ntfs quick label={LABEL}",
            "assign letter=R",
        ]
    else:
        require(local(IMAGE).st_size == 96 * 1024**2 + 512, "Размер образа")
        commands = select
    lab.diskpart(WORK, commands)
    info = win32api.GetVolumeInformation(str(VOL))
    require(
        info[0] == LABEL
        and info[-1] == "NTFS"
        and 50 * 1024**2 < shutil.disk_usage(VOL).total <= 96 * 1024**2,
        "Учебный том не найден",
    )


def prepare():
    """Остановиться между изменением данных и подтверждением в SQLite."""
    WORK.mkdir()
    attach(True)
    pw = secrets.token_hex(16)
    with (WORK / "code.bin").open("xb") as f:
        f.write(win32crypt.CryptProtectData(pw.encode(), "Trial13", None, None, None, 1))
        f.flush()
        os.fsync(f.fileno())
    with FILE.open("xb") as f:
        f.write(TEXT)
    s = storage.Storage(WORK / "Restore")
    db = demo_catalog()
    db.hashes[sha256(TEXT).hexdigest()] = "Test.Volume.13"
    r = Scanner(db).run([FILE])
    metrics.finish(r, 0)
    doc = s.finish(db, "Выборочная", [FILE], storage.stamp(), r)
    uid = vault.isolate(s, doc, doc["result"]["hits"][0], pw, db)
    with patch.object(ledger, "complete", side_effect=InterruptedError):
        try:
            vault.release(s, uid, pw)
        except InterruptedError:
            require(
                ledger.pending(s)[0]["op"] == "restore"
                and not (s.vault / (uid + ".vqr")).exists()
                and FILE.read_bytes() == TEXT,
                "Точка восстановления",
            )
        else:
            raise ValueError("Нет остановки до подтверждения")
    other = storage.Storage(WORK / "Export")
    replace = os.replace

    def stop(tmp, dest):
        """Приостановить опыт между публикациями JSON и HTML."""
        replace(tmp, dest)
        require(
            dest.suffix == ".json"
            and not dest.with_suffix(".html").exists()
            and other.con.execute("SELECT COUNT(*) FROM exports").fetchone() == (1,),
            "Точка экспорта",
        )
        lab.message(
            "Клон Verdict-Low13 · две контрольные точки\n\n1. Из карантина C: возвращён текст на новый VHD R:.\nБайты совпали, VQR удалён, подтверждение в очереди.\n2. В отдельной базе записаны SQLite и JSON.\nHTML ещё не опубликован, экспорт в очереди.\n\nОжидание отключения питания клона.\nОК — продолжить без отключения."
        )

    with patch.object(storage.os, "replace", stop):
        other.finish(db, "Выборочная", [FILE], storage.stamp(), r)
    other.close()
    s.close()


def after():
    """Подтвердить состояние обоих томов и сравнить отчёты с базами."""
    local(WORK)
    attach(False)
    try:
        require(FILE.read_bytes() == TEXT, "Восстановленный текст не совпал")
        pw = win32crypt.CryptUnprotectData((WORK / "code.bin").read_bytes(), None, None, None, 1)[
            1
        ].decode()
        s = storage.Storage(WORK / "Restore")
        try:
            job = ledger.pending(s)[0]
            require(job["op"] == "restore" and job["meta"]["path"] == str(FILE), "Очередь возврата")
            vault.reconcile(s, pw, job)
            require(
                s.read(job["meta"]["scan"])["result"]["hits"][0]["action"] == "Восстановлено"
                and not vault.entries(s)
                and not ledger.pending(s)
                and FILE.read_bytes() == TEXT,
                "Решение",
            )
        finally:
            s.close()
        review(s.root)
        export = WORK / "Export"
        reports = export / "Отчёты"
        require(
            len(list(reports.glob("*.json"))) == 1 and not list(reports.glob("*.html")),
            "До повтора экспорта",
        )
        e = storage.Storage(export)
        e.close()
        review(export)
    finally:
        lab.diskpart(WORK, [f'select vdisk file="{IMAGE}"', "detach vdisk"])
    lab.message(
        "После отключения питания · 2 из 2\n\nВосстановление C: → R: · текст совпал побайтово.\nИндекс обновлён, повторной выгрузки не было.\nЭкспорт · до открытия был только JSON.\nПосле открытия оба отчёта совпали с базой.\n\nSQLite, цепочки событий и файлы VQR согласованы.\nОчереди пусты. Учебный VHD отключён."
    )


def main():
    """Запрещать опыт вне выделенного клона."""
    lab.MACHINE = UUID("f954a4f0-6b59-4cbc-a2b5-a87687c238c1")
    if not lab.on_clone() or not ctypes.windll.shell32.IsUserAnAdmin():
        lab.message("Требуются права администратора в клоне Verdict-Low13.")
        return
    try:
        local(WORK.parent)
        if WORK.exists():
            if (
                lab.message(
                    "Подключить учебный VHD повторно и сверить записи после перезапуска?", 4
                )
                == 6
            ):
                after()
        elif (
            lab.message("Создать в клоне новый VHD 96 МиБ и подготовить опыт с потерей питания?", 4)
            == 6
        ):
            prepare()
    except Exception as exc:
        lab.message(type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__":
    main()
