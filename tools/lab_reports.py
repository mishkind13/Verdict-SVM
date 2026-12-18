"""Оконная сверка результатов в гостевой Windows. Только чтение после закрытия сканера."""

import ctypes
import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from hashlib import sha256
from pathlib import Path

from verdict import VERSION
from verdict.scan import local
from verdict.storage import as_html


def require(condition, reason):
    """Сообщить оператору о первом расхождении, не раскрывая путей."""
    if not condition:
        raise ValueError(reason)


def check_result(r):
    """Сверить полный отчёт со счётчиками групп до округления значений в окне."""
    groups = r["archive_formats"]
    require(set(groups) <= {"7zip", "zip", "rar"}, "Неизвестный формат")
    require(sum(s["seen"] for s in groups.values()) == r["archives_seen"], "Число архивов")
    require(all(0 <= s["limited"] <= s["seen"] for s in groups.values()), "Ограничения архивов")
    require(
        sum(s["members"] for s in groups.values())
        == r["members_checked"]
        == sum(r["member_methods"].values()),
        "Число вложений",
    )
    require(sum(r["limit_counts"].values()) == r["skipped"], "Сумма ограничений")
    rows = r["read_groups"]
    require(sum(s["files"] for s in rows) == r["files_hashed"], "Число файлов")
    require(sum(s["bytes"] for s in rows) == r["hashed_bytes"], "Объём чтения")
    require(
        abs(sum(s["worker_seconds"] for s in rows) - r["hash_worker_seconds"]) <= 0.000003,
        "Время чтения",
    )
    require(
        0
        <= r["decoder_timeouts"]
        <= r["decoder_runs"]
        <= sum(groups.get(k, {}).get("seen", 0) for k in ("rar", "7zip")),
        "Число декодеров",
    )
    require(0 <= r["decoder_peak"] <= r["peak_bytes"], "Память декодеров")
    require(not r["decoder_unmeasured"], "Неполные измерения")
    if timing := r.get("timing"):
        for key in ("max_progress_seconds", "max_ui_seconds"):
            require(0 <= timing[key] <= r["elapsed"] + 0.001, "Интервал вне проверки")
        require(0 <= r["max_read_seconds"] <= r["hash_seconds"] + 0.000001, "Долгое чтение")
        require(
            0 <= timing["ui_gaps"] * timing["threshold_seconds"] <= r["elapsed"] + 0.001,
            "Число задержек",
        )
    require(not r["stopped"], "Проверка остановлена")


def review(root):
    """Проверить структуру SQLite, цепочку событий и экспорт каждого сеанса без записи."""
    db = root / "events.sqlite"
    folder = root / "Отчёты"
    local(db)
    local(folder)
    names = set()
    series = []
    found = 0
    count = 0
    decoders = 0
    archives = 0
    members = 0
    chain = "0" * 64
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        require(con.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Структура SQLite")
        require(
            not con.execute("SELECT 1 FROM vault_pending").fetchone(),
            "Не завершена сверка карантина",
        )
        require(not con.execute("SELECT 1 FROM exports").fetchone(), "Экспорт отложен")
        indexed = set()
        for uid, record in con.execute("SELECT id,meta FROM vault"):
            meta = json.loads(record)
            require(re.fullmatch(r"[a-f0-9]{32}", uid) and uid == meta["id"], "Индекс карантина")
            vault_dir = root / "Примеры" if meta.get("demo") else root
            item = vault_dir / "Карантин" / (uid + ".vqr")
            require(local(item).st_size >= 44, "Размер контейнера")
            indexed.add(item)
        actual = set()
        for parent in (root, root / "Примеры"):
            directory = parent / "Карантин"
            if directory.exists():
                local(directory)
                actual.update(directory.glob("*.vqr"))
        require(indexed == actual, "Состав карантина")
        for payload, saved in con.execute("SELECT payload,chain FROM events ORDER BY seq"):
            chain = sha256((chain + payload).encode()).hexdigest()
            require(chain == saved, "Цепочка журнала")
            count += 1
        require(count, "Пустой журнал")
        for ident, report in con.execute("SELECT * FROM scans ORDER BY rowid"):
            require(re.fullmatch(r"[a-f0-9-]{1,64}", ident), "Идентификатор отчёта")
            base = folder / ident
            for ext in (".html", ".json"):
                local(base.with_suffix(ext))
            doc = json.loads(base.with_suffix(".json").read_text(encoding="utf-8"))
            require(
                doc == json.loads(report) and doc["id"] == ident and doc["version"] == VERSION,
                "Содержимое JSON",
            )
            require(
                base.with_suffix(".html").read_text(encoding="utf-8") == as_html(doc),
                "Содержимое HTML",
            )
            check_result(doc["result"])
            r = doc["result"]
            if t := r.get("timing"):
                series.append(
                    f"{len(names) + 1}. {r['checked']} об. · {r['startup_seconds']:.3f} с · {r['elapsed']:.3f} с · "
                    f"{r['hash_mbps']:.2f} МБ/с · {t['max_ui_seconds']:.2f} / "
                    f"{t['max_progress_seconds']:.2f} / {r['max_read_seconds']:.2f} с"
                )
            found += len(doc["result"]["hits"])
            decoders += doc["result"]["decoder_runs"]
            archives += doc["result"]["archives_seen"]
            members += doc["result"]["members_checked"]
            names.add(ident)
    require(
        names
        and all(
            {p.stem for p in folder.glob("*" + suffix)} == names for suffix in (".json", ".html")
        ),
        "Состав каталога отчётов",
    )
    return "\n".join(
        [
            "Приложение закрыто · проверка только для чтения",
            f"SQLite · структура в порядке · сеансов {len(names)}",
            f"Цепочка SHA-256 · сверено событий {count}",
            f"Последний хеш журнала · {chain[:24]}…",
            f"JSON совпадает с SQLite · {len(names)} из {len(names)}",
            f"HTML совпадает с повторным формированием · {len(names)} из {len(names)}",
            f"Индекс совпадает с файлами VQR · {len(indexed)} · очереди пусты",
            "Группы размеров, объём и время потоков согласованы.",
            f"Архивы по всем сеансам · {archives} · прочитано вложений {members}",
            f"Декодеров запущено за все проверки · {decoders}",
            f"Совпадений за все проверки · {found}",
            "Расхождений в отчётах не найдено.",
            *(
                ["Запуск · проверка · чтение · максимумы окна / сканера / чтения", *series[-8:]]
                if series
                else []
            ),
        ]
    )


def pilot(root):
    """Сверить повторную установку пакета и возврат учебного файла на основном стенде."""
    from verdict.catalog import Catalog

    result = review(root)
    package = root / "active.vdb"
    local(package)
    base = Catalog(root.parent)
    require(package.read_bytes() == (root.parent / "Update.vdb").read_bytes(), "Активный пакет")
    require(base.update(package).revision == base.revision, "Ревизия пакета")
    with closing(
        sqlite3.connect((root / "events.sqlite").as_uri() + "?mode=ro&immutable=1", uri=True)
    ) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        events = [json.loads(p) for (p,) in con.execute("SELECT payload FROM events ORDER BY seq")]
        for prefix in (
            "Обновление базы · ",
            "Помещён в карантин · ",
            "Проверена целостность карантина · ",
            "Восстановлено · ",
        ):
            require(any(e[2].startswith(prefix) and e[3] == "Успех" for e in events), prefix)
        require(not con.execute("SELECT 1 FROM vault").fetchone(), "Карантин не пуст")
        reports = [json.loads(p) for (p,) in con.execute("SELECT report FROM scans")]
    hits = [
        h
        for doc in reports
        if doc["mode"] == "Учебный пример"
        for h in doc["result"]["hits"]
        if h["action"] == "Восстановлено"
    ]
    require(len(hits) == 1, "Решение о возврате")
    item = Path(hits[0]["path"])
    require(item.parent.parent == root / "Примеры" and item.name == "Контроль.txt", "Учебный путь")
    original = b"VERDICT-SVM-CHECK-01"
    require(
        local(item).st_size == len(original)
        and item.read_bytes() == original
        and hits[0]["digest"] == sha256(original).hexdigest(),
        "Содержимое после возврата",
    )
    return "Пакет совпал · Контроль.txt восстановлен, SHA-256 совпал\n" + result


def main():
    """Разрешить контроль только с DVD в учётной записи Lab."""
    drive = Path(sys.executable).anchor
    if not (
        getattr(sys, "frozen", False)
        and os.name == "nt"
        and Path.home().name == "Lab"
        and ctypes.windll.kernel32.GetDriveTypeW(drive) == 5
    ):
        return
    dialog = ctypes.windll.user32.MessageBoxW
    title = "Вердикт-СВМ " + VERSION + " · сверка отчётов"
    if dialog(None, "После закрытия Verdict17 проверить отчёты и журнал?", title, 4) != 6:
        return
    try:
        result = pilot(Path.home() / "Desktop" / "Verdict17" / "Данные")
    except Exception as exc:
        result = "Сверка не завершена · " + (
            str(exc) if type(exc) is ValueError else type(exc).__name__
        )
    dialog(None, result, title, 0)


if __name__ == "__main__":
    main()
