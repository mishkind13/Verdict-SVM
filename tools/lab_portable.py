"""Проверка резервного чтения без изменения системных файлов в ВМ."""

import ctypes
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from verdict import VERSION, containers, decoder


def child():
    """Подменить только путь поиска archiveint.dll в дочернем испытательном процессе."""
    if decoder.CHANNEL not in os.environ:
        return False
    empty = Path(sys.executable).parent / "NoLibrary"
    with patch.object(
        containers, "win32api", SimpleNamespace(GetSystemDirectory=lambda: str(empty))
    ):
        return decoder.internal()


def run(root):
    """Сравнить счётчики и хеши на контрольных архивах с DVD."""
    from verdict.samples import demo_catalog
    from verdict.scan import Scanner

    def scan(name, members, hits, errors, expected=""):
        db = demo_catalog()
        if name in ("Solid.rar", "BadSolid.rar", "Packed.rar", "Five.rar"):
            db.hashes["2eaebb4c18cdef7f20089f8a2fa3475bc59c2a193f66e2f1513609a4bef13e22"] = (
                "Test.Hash.Txt"
            )
        r = Scanner(db).run([root / name])
        if (
            (r.members_checked, len(r.hits), r.skipped) != (members, hits, errors)
            or (expected and not any(expected in value[1] for value in r.errors))
            or r.decoder_timeouts
            or r.stopped
        ):
            raise ValueError(f"{name} · {r.members_checked} · {len(r.hits)} · {r.errors[:1]}")
        return r.decoder_runs

    runs = scan("Text.7z", 4, 1, 0)
    runs += scan("Copy.7z", 1, 1, 0)
    runs += scan("Bad.7z", 0, 0, 1, "CRC32")
    runs += scan("Stored.rar", 4, 0, 0)
    runs += scan("Packed.rar", 2, 2, 0)
    runs += scan("Solid.rar", 2, 2, 0)
    runs += scan("BadSolid.rar", 1, 1, 1, "сумм")
    runs += scan("Five.rar", 2, 2, 0)
    if runs != 7:
        raise ValueError("Число дочерних процессов")
    return "8 из 8 · семь запусков декодера\n\n7z LZMA2 с ZIP · 4 вложения, маркер найден\n7z Copy · маркер найден · неверная CRC32 отклонена\nRAR без сжатия · 4 вложения\nСжатые RAR3, RAR3 solid, RAR5 solid · 6 из 6 хешей\nRAR3 solid с неверной CRC32 · принят только первый текст\n\nФайлы Windows не изменялись."


def main():
    """Работать только с учебного DVD гостевой системы."""
    root = Path(sys.executable).parent
    if not (
        getattr(sys, "frozen", False)
        and Path.home().name == "Lab"
        and ctypes.windll.kernel32.GetDriveTypeW(root.anchor) == 5
    ):
        return
    dialog = ctypes.windll.user32.MessageBoxW
    title = "Вердикт-СВМ " + VERSION + " · архивы без системной DLL"
    if (
        dialog(None, "Смоделировать отсутствие archiveint.dll на восьми образцах DVD?", title, 4)
        != 6
    ):
        return
    try:
        result = run(root)
    except Exception as exc:
        result = "Сверка не завершена · " + str(exc)[:280]
    dialog(None, result, title, 0)


if __name__ == "__main__" and not child():
    main()
