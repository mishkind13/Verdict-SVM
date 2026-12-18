"""Проверка двух специально созданных томов с одной буквой только в клоне Verdict-Low14."""

import ctypes
import os
import secrets
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path
from uuid import UUID

import win32api

from tools import lab_outage as lab
from tools.lab_reports import require, review
from verdict import ledger, metrics, storage, vault
from verdict.samples import demo_catalog
from verdict.scan import Scanner, local

ROOT = Path("C:/Users/Lab/Documents/VolumeTrial14")
VOLUME = Path("R:/")
FILE = VOLUME / "Neutral.txt"
TEXT = b"Verdict training text for testing the original drive."
ORIGINAL = ROOT / "first.vhd"
OTHER = ROOT / "second.vhd"
LABEL = "FirstLab14"
RECONNECT = r"""
$ErrorActionPreference='Stop'
$path='C:\Users\Lab\Documents\VolumeTrial14\first.vhd'
$image=Get-DiskImage -ImagePath $path
if (-not $image.Attached) {Mount-DiskImage -ImagePath $path | Out-Null}
$disk=Get-DiskImage -ImagePath $path | Get-Disk
if ($disk.Size -ne 96MB) {exit 21}
$parts=@($disk | Get-Partition | Where-Object {$_.Size -gt 50MB -and $_.Size -le 96MB})
if ($parts.Count -ne 1) {exit 22}
$volume=$parts[0] | Get-Volume
if ($volume.FileSystemLabel -ne 'FirstLab14' -or $volume.FileSystem -ne 'NTFS') {exit 23}
if ($parts[0].DriveLetter -ne 'R') {
    if (Test-Path -LiteralPath 'R:\') {exit 24}
    $parts[0] | Set-Partition -NewDriveLetter R
}
"""


def empty():
    """Проверить, что буква не используется."""
    require(not win32api.GetLogicalDrives() & (1 << 17), "Буква R занята")


def check(label):
    """Проверить метку, тип и размер только что созданного тома."""
    info = win32api.GetVolumeInformation(str(VOLUME))
    require(
        info[0] == label
        and info[-1] == "NTFS"
        and 50 * 1024**2 < shutil.disk_usage(VOLUME).total <= 96 * 1024**2,
        "Неверный VHD",
    )
    return info[1] & 0xFFFFFFFF


def create(image, label):
    """Создать новый учебный VHD по фиксированному пути, не выбирать физические диски."""
    empty()
    local(ROOT)
    require(image in (ORIGINAL, OTHER) and not image.exists(), "Неверный путь")
    lab.diskpart(
        ROOT,
        [
            f'create vdisk file="{image}" type=fixed maximum=96',
            f'select vdisk file="{image}"',
            "attach vdisk",
            "create partition primary",
            f"format fs=ntfs quick label={label}",
            "assign letter=R",
        ],
    )
    return check(label)


def detach(image):
    """Отсоединять только указанный учебный образ."""
    require(image in (ORIGINAL, OTHER) and local(image).st_size == 96 * 1024**2 + 512, "Размер VHD")
    lab.diskpart(ROOT, [f'select vdisk file="{image}"', "detach vdisk"])
    empty()


def reconnect():
    """Вернуть исходный VHD под прежней буквой без форматирования."""
    empty()
    require(local(ORIGINAL).st_size == 96 * 1024**2 + 512, "Размер первого VHD")
    shell = Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    code = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-Command", RECONNECT],
        creationflags=subprocess.CREATE_NO_WINDOW,
        capture_output=True,
        timeout=160,
    )
    require(code.returncode == 0, "Подключение · " + str(code.returncode))
    return check(LABEL)


def run():
    """Не менять код восстановления при подмене и возврате учебного носителя."""
    local(ROOT.parent)
    require(shutil.disk_usage(ROOT.parent).free > 600 * 1024**2, "Мало места")
    ROOT.mkdir()
    original = create(ORIGINAL, LABEL)
    pw = secrets.token_hex(18)
    s = storage.Storage(ROOT / "Session")
    try:
        db = demo_catalog()
        db.hashes[sha256(TEXT).hexdigest()] = "Test.Volume.14"
        with FILE.open("xb") as f:
            f.write(TEXT)
            f.flush()
            os.fsync(f.fileno())
        r = Scanner(db).run([FILE])
        metrics.finish(r, 0)
        doc = s.finish(db, "Выборочная", [FILE], storage.stamp(), r)
        uid = vault.isolate(s, doc, doc["result"]["hits"][0], pw, db)
        item = s.vault / (uid + ".vqr")
        saved = item.read_bytes()
        meta = vault.verify_entry(s, uid, pw)
        require(not FILE.exists() and meta["volume_serial"] == original, "Изоляция")

        def refused(expected):
            """Проверить исходный контейнер, решение и пустую очередь при отказе."""
            try:
                vault.release(s, uid, pw)
            except ValueError as exc:
                require(str(exc) == expected, str(exc))
            else:
                raise ValueError("Ожидался отказ")
            require(
                item.read_bytes() == saved
                and vault.verify_entry(s, uid, pw) == meta
                and not ledger.pending(s)
                and s.read(doc["id"])["result"]["hits"][0]["action"] == "В карантине",
                "Состояние карантина",
            )

        detach(ORIGINAL)
        refused(vault.NO_VOLUME)
        other = create(OTHER, "OtherLab14")
        require(other != original, "Совпали номера томов")
        refused(vault.WRONG_VOLUME)
        require(not FILE.exists(), "Лишний файл")
        detach(OTHER)
        lab.message(
            "Штатные отказы · 2 из 2\n\nПервый VHD отключён · восстановление отложено.\nВторой VHD под той же буквой · запись отклонена.\nНа другом диске файл не создан.\nКонтейнер совпал побайтово, решение сохранено.\nОчередь пуста.\n\nОК — вернуть исходный VHD."
        )
        require(reconnect() == original, "Исходный номер")
        vault.release(s, uid, pw)
        require(
            FILE.read_bytes() == TEXT
            and not item.exists()
            and not ledger.pending(s)
            and not vault.entries(s)
            and s.read(doc["id"])["result"]["hits"][0]["action"] == "Восстановлено",
            "Возврат",
        )
        detach(ORIGINAL)
    finally:
        s.close()
    review(s.root)
    lab.message(
        "Исходный VHD подключён повторно.\nВосстановленный текст совпал побайтово.\nРешение в отчёте — «Восстановлено».\nОчередь и карантин пусты.\nSQLite, журнал, HTML и JSON согласованы.\nОба учебных тома отключены."
    )


def main():
    """Ограничить опыт отдельным клоном и подтверждением оператора."""
    lab.MACHINE = UUID("0232cca3-ea07-4f4f-b30e-4b1079cd0929")
    if not lab.on_clone() or not ctypes.windll.shell32.IsUserAnAdmin():
        return
    if lab.message("Проверить восстановление на двух новых учебных VHD по 96 МиБ в клоне?", 4) != 6:
        return
    try:
        run()
    except Exception as exc:
        lab.message(type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__":
    main()
