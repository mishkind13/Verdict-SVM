"""Оконная проверка вычислений 0.27 на контрольном DVD гостевой Windows."""

import ctypes
import sys
from hashlib import file_digest
from pathlib import Path

import psutil

from verdict import analysis as ai
from verdict import neural as nn
from verdict import publisher
from verdict.catalog import Catalog
from verdict.neural_weights import CHECKSUM
from verdict.scan import Scanner


def measure():
    """Подставить имена правил вместо совпадений, отдельно проверить издателя файла Windows."""
    db = Catalog(Path("D:/Verdict27"))
    scanner = Scanner(db)
    for rule in db.rules:
        scanner.check("neutral.dat", None, "a" * 64, 0, signature=rule.identifier)
    result = scanner.result
    ai.automatic(result, ai.Settings(), db, False, lambda: False)
    stats = result.auto_analysis
    known = limited = 0
    for hit in result.hits:
        answer = hit.analysis
        ai.CHECK.validate({k: answer[k] for k in ai.SCHEMA["required"]})
        if answer.get("limited"):
            limited += 1
        if hit.name in nn.SPECIFIC and answer["association"] == nn.SPECIFIC[hit.name][1]:
            known += 1
        if answer["mode"] != ai.BUILTIN or hit.action != "Без изменений":
            raise ValueError("Различия режима")
    if (known, limited, stats["neural"]) != (5, 2459, 3344):
        raise ValueError("Различия статистики")
    signer = ""
    for name in ("ntoskrnl.exe", "kernel32.dll", "wintrust.dll", "ntdll.dll"):
        path = Path("C:/Windows/System32") / name
        with path.open("rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        status, signer = publisher.inspect({"path": str(path), "digest": digest, "kind": "Файл"})
        if signer:
            break
    peak = psutil.Process().memory_info().peak_wset / 1e6
    return (
        f"{nn.MODEL}  ·  {db.version}  ·  CPU  ·  {CHECKSUM[:16]}…\n\n"
        f"Одиночные правила YARA   {stats['neural']} из 3344\n"
        f"Конкретный тип   {len(result.hits) - limited}   ·   общий индикатор   {limited}\n"
        f"Правила из отчёта SSD   {known} из 5   ·   JSON проверен\n"
        f"Автоанализ   {stats['elapsed_ms']} мс   ·   пик утилиты   {peak:.1f} МБ\n"
        "Использованы имена правил без образцов угроз.\n\n"
        f"{name}   ·   {signer or 'Издатель неизвестен'}\n{status}"
    )


if __name__ == "__main__":
    title = "Вердикт-СВМ · Проверка автономного анализа"
    dvd = Path(sys.executable).parent
    if (
        getattr(sys, "frozen", False)
        and Path.home().name == "Lab"
        and ctypes.windll.kernel32.GetDriveTypeW(dvd.anchor) == 5
    ):
        try:
            msg = measure()
        except Exception as exc:
            msg = "Ошибка проверки · " + type(exc).__name__
        ctypes.windll.user32.MessageBoxW(None, msg, title, 0)
