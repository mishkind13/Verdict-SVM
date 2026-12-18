"""Испытание прерываний только в одноразовых каталогах Lab на виртуальном стенде."""

import ctypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from tools.lab_reports import require, review
from verdict import VERSION, ledger, metrics, storage, vault
from verdict.samples import demo_catalog, examples
from verdict.scan import Scanner

CASES = {
    "put-write": "Запись VQR · оригинал остался",
    "put-two": "Перенос · обе копии сохранены",
    "put-index": "Перенос · индекс восстановлен",
    "restore-write": "Запись текста · остался только VQR",
    "restore-index": "Восстановление · подтверждён исходный текст",
    "erase": "Удаление · завершено после обнуления",
    "export": "Экспорт · повторён при открытии",
}
MARK = "VERDICT_LAB_RECOVERY"
TITLE = "Вердикт-СВМ " + VERSION + " · испытание карантина"


def interrupt(*args, **kwargs):
    """Завершить только собственный процесс без выхода из контекстных менеджеров."""
    os._exit(47)


def child():
    """Подготовить единственный учебный объект и прервать операцию в заданной точке."""
    name, case, pw = os.environ[MARK].split("/")
    if not re.fullmatch("Verdict11-[0-9a-z_]{8}", name) or case not in CASES:
        return
    root = Path(tempfile.gettempdir()) / name
    if not root.is_dir() or any(root.iterdir()):
        return
    s = storage.Storage(root / "Данные")
    db = demo_catalog()
    source = examples(s.lab) / "Контроль.txt"
    result = Scanner(db).run([source])
    metrics.finish(result, 0)
    doc = s.finish(db, "Учебный пример", [source], storage.stamp(), result)
    hit = doc["result"]["hits"][0]
    transfer = case.startswith("put") or case == "export"
    if not transfer:
        uid = vault.isolate(s, doc, hit, pw)
    original = vault.disposition

    def stop(handle, remove):
        if case == "erase" or (case.endswith("write") and not remove):
            interrupt()
        original(handle, remove)
        if not remove and case == "put-two":
            interrupt()

    trigger = patch.object(vault, "disposition", stop)
    if case.endswith("index"):
        trigger = patch.object(ledger, "complete", interrupt)
    if case == "export":
        trigger = patch.object(storage, "write_report", interrupt)
    with trigger:
        if transfer:
            vault.isolate(s, doc, hit, pw)
        else:
            vault.release(s, uid, pw, delete=case == "erase")


def prepare(root, case, pw):
    """Проверить код выхода и фактическое состояние файлов до запуска сверки."""
    child_env = {**os.environ, MARK: "/".join((root.name, case, pw))}
    code = subprocess.run(
        [sys.executable], env=child_env, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW
    ).returncode
    require(code == 47, f"Код завершения {code}")
    source = next((root / "Данные" / "Примеры").glob("Опыт-*")) / "Контроль.txt"
    files = list((source.parent.parent / "Карантин").glob("*.vqr"))
    require(source.exists() == (case in {"put-write", "put-two", "restore-index"}), "Исходный путь")
    require(len(files) == int(case not in {"put-write", "restore-index"}), "Число VQR")
    if case == "erase":
        require(files[0].read_bytes() == bytes(44 + len(vault.ALLOWED[source.name])), "Обнуление")
    if source.exists():
        require(source.read_bytes() == vault.ALLOWED[source.name], "Учебный текст")
    return source


def verify(root, case, pw, manual=False):
    """Сверить БД, журнал, содержимое контейнера и оба представления отчёта."""
    s = storage.Storage(root / "Данные")
    try:
        job = ledger.pending(s)
        require(bool(job) == (case != "export" and not manual), "Отложенное действие")
        if job:
            vault.reconcile(s, pw, job[0])
        entries = vault.entries(s)
        expected = case not in {"put-write", "restore-index", "erase"}
        require(len(entries) == int(expected), "Число записей")
        if entries:
            vault.verify_entry(s, entries[0]["id"], pw)
        action = s.read(s.history()[0])["result"]["hits"][0]["action"]
        value = {
            "put-write": "Без изменений",
            "restore-index": "Восстановлено",
            "erase": "Удалено из карантина",
            "put-two": "Копия в карантине · проверьте исходный путь",
        }.get(case, "В карантине")
        require(action == value, "Решение оператора")
    finally:
        s.close()
    review(s.root)


def trial(case, manual=False):
    """Использовать отдельные временные данные и отдельную копию программы с DVD."""
    pw = (
        secrets.token_hex(12)
        if not manual
        else "".join(secrets.choice("0123456789") for _ in range(14))
    )
    with tempfile.TemporaryDirectory(prefix="Verdict11-") as directory:
        root = Path(directory)
        source = prepare(root, case, pw)
        if manual:
            dvd = Path("D:/Verdict11")
            require(ctypes.windll.kernel32.GetDriveTypeW(dvd.anchor) == 5, "Нужен DVD с комплектом")
            for name in (
                "Verdict.exe",
                "Verdict.exe.sig",
                "rules.yar",
                "rules.yar.sig",
                "signatures.sqlite",
                "signatures.sqlite.sig",
                "Notices.txt",
            ):
                shutil.copyfile(dvd / name, root / name)
            dialog = ctypes.windll.user32.MessageBoxW
            dialog(
                None,
                "Одноразовый код учебного примера\n"
                + pw
                + "\n\nВ программе выполните сверку и закройте окно.",
                TITLE,
                0,
            )
            code = subprocess.run(
                [str(root / "Verdict.exe")],
                cwd=root,
                env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"},
            ).returncode
            require(code == 0, "Работа окна")
        verify(root, case, pw, manual)
        require(
            source.exists() == (case in {"put-write", "put-two", "restore-index"}),
            "Копии после сверки",
        )
        if source.exists():
            require(source.read_bytes() == vault.ALLOWED[source.name], "Контроль после сверки")


def main():
    """Не выполнять проверок вне стенда и не изменять основной экземпляр."""
    if not (
        getattr(sys, "frozen", False)
        and os.name == "nt"
        and Path.home().name == "Lab"
        and ctypes.windll.kernel32.GetDriveTypeW(Path(sys.executable).anchor) == 5
    ):
        return
    if MARK in os.environ:
        try:
            child()
        except Exception:
            os._exit(48)
        return
    dialog = ctypes.windll.user32.MessageBoxW
    answer = dialog(
        None,
        "Проверить семь аварийных завершений на учебных данных?\nДа — серия, Нет — отдельный опыт с окном программы.",
        TITLE,
        3,
    )
    case = "put-index"
    try:
        if answer == 6:
            for case in CASES:
                trial(case)
            result = "Пройдено 7 из 7 · каждый процесс завершён с кодом 47\n\n" + "\n".join(
                CASES.values()
            )
        elif answer == 7:
            trial(case, True)
            result = "Сверка в Verdict.exe выполнена. Исходный текст не извлечён.\nКонтейнер и решение в отчёте подтверждены."
        else:
            return
        dialog(
            None,
            result
            + "\n\nSQLite, цепочка событий, HTML и JSON проверены.\nВременные каталоги удалены.",
            TITLE,
            0,
        )
    except Exception as exc:
        dialog(
            None,
            case + " · " + (str(exc) if type(exc) is ValueError else type(exc).__name__),
            TITLE,
            0,
        )


if __name__ == "__main__":
    main()
