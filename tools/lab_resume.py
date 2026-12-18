"""Повтор сверки после изменения буквы диска только в клоне Verdict-Low13."""

import ctypes
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import win32api

from tools import lab_outage as lab
from tools import lab_restore as trial
from tools.lab_reports import require
from verdict.scan import local

MOUNT = r"""
$ErrorActionPreference='Stop'
$path='C:\Users\Lab\Documents\TrialReturn13\new.vhd'
$image=Get-DiskImage -ImagePath $path
if (-not $image.Attached) {Mount-DiskImage -ImagePath $path | Out-Null}
$disk=Get-DiskImage -ImagePath $path | Get-Disk
if ($disk.Size -ne 96MB) {exit 21}
$parts=@($disk | Get-Partition | Where-Object {$_.Size -gt 50MB -and $_.Size -le 96MB})
if ($parts.Count -ne 1) {exit 22}
$volume=$parts[0] | Get-Volume
if ($volume.FileSystemLabel -ne 'TrialReturn13' -or $volume.FileSystem -ne 'NTFS') {exit 23}
if ($parts[0].DriveLetter -ne 'R') {
    if (Test-Path -LiteralPath 'R:\') {exit 24}
    $parts[0] | Set-Partition -NewDriveLetter R
}
"""


def mount_existing(new):
    """Назначить свободную букву R только разделу конкретного образа после проверки."""
    require(not new and local(trial.IMAGE).st_size == 96 * 1024**2 + 512, "Размер VHD")
    shell = Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    code = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-Command", MOUNT],
        creationflags=subprocess.CREATE_NO_WINDOW,
        capture_output=True,
        timeout=100,
    )
    if code.returncode:
        raise ValueError(
            f"VHD · {code.returncode} · " + code.stderr.decode("cp866", errors="replace")[:125]
        )
    info = win32api.GetVolumeInformation(str(trial.VOL))
    require(
        info[0] == trial.LABEL
        and info[-1] == "NTFS"
        and 50 * 1024**2 < shutil.disk_usage(trial.VOL).total <= 96 * 1024**2,
        "Неверный том",
    )


def main():
    """Выполнять только сверку с имеющимся образом в выделенном клоне."""
    lab.MACHINE = UUID("f954a4f0-6b59-4cbc-a2b5-a87687c238c1")
    if not lab.on_clone() or not ctypes.windll.shell32.IsUserAnAdmin():
        return
    if (
        lab.message(
            "Сверить раздел ранее созданного new.vhd, вернуть букву R и проверить очереди?", 4
        )
        == 6
    ):
        try:
            with patch.object(trial, "attach", mount_existing):
                trial.after()
        except Exception as exc:
            lab.message(type(exc).__name__ + " · " + str(exc)[:155])


if __name__ == "__main__":
    main()
