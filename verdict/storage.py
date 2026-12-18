"""Локальный журнал, протоколы и аутентификация оператора."""

import getpass
import hashlib
import hmac
import html
import json
import msvcrt
import os
import platform
import secrets
import shutil
import sqlite3
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import win32con
import win32file

from . import VERSION, analysis, metrics
from .scan import local

MARGIN = 1024 * 1024
SPACE = "Недостаточно места. Освободите место для данных и оставьте не менее 1 МиБ для журнала."
WRITE_ERROR = "Не удалось записать данные. Проверьте свободное место и права на папку."


def require_space(folder, amount=0):
    """Проверить доступное место перед операцией, оставляя запас для SQLite."""
    local(folder)
    if shutil.disk_usage(folder).free < MARGIN + amount:
        raise ValueError(SPACE)


def stamp():
    """Сформировать локальную временную метку с часовым поясом."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def encode(obj):
    """Сериализовать запись в стабильное представление JSON."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False)


def html_parts(report):
    """Любые данные, включая имена вложений и пути, выводить только как текст."""
    esc = html.escape
    r = dict(report["result"])
    for key in ("member_methods", "sectors", "limit_counts", "archive_issues"):
        if r.get(key):
            r[key] = dict(sorted(r[key].items()))
    yield """<!doctype html><html lang="ru"><meta charset="utf-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>Вердикт-СВМ · Протокол проверки</title>
    <style>body{font:16px Segoe UI,sans-serif;color:#142d40;max-width:980px;margin:5% auto;padding:16px;overflow-wrap:anywhere}
    h1{color:#10665e}article{padding:18px;border:1px solid #bdced5;margin:12px 0;border-radius:10px}
    small{color:#345}</style><h1>Вердикт-СВМ · Протокол проверки</h1>"""
    for key, label in [
        ("id", "Сеанс"),
        ("host", "Узел"),
        ("os", "ОС"),
        ("version", "Версия"),
        ("base", "База сигнатур"),
        ("mode", "Режим"),
        ("start", "Начало"),
        ("end", "Окончание"),
    ]:
        yield f"<div>{label} — {esc(report[key])}</div>"
    yield f"<p>Объекты — {esc(' · '.join(report['targets']))}</p>"
    status = (
        metrics.outcome(r)
        if "file_checks" in r
        else ("Остановлено" if r["stopped"] else "Завершено")
    )
    yield "<h2>" + status + "</h2>"
    yield f"<p>Проверено {r['checked']} · Совпадений {len(r['hits'])} · Пропусков и ограничений {r['skipped']}</p>"
    yield "<p>Отсутствие совпадений не гарантирует безопасность.</p>"
    yield f"<p>Прочитано {r.get('processed_bytes', 0) / 1048576:.1f} МиБ · длительность {metrics.elapsed_text(float(r.get('elapsed', 0)))}</p>"
    yield f"<p>Проверено файлов свыше 16 МиБ — {r.get('large_scanned', 0)} · только SHA-256 — {r.get('hash_only', 0)} · крупные архивы без распаковки — {r.get('archive_limited', 0)}</p>"
    for value in metrics.lines(r):
        yield "<p>" + esc(value) + "</p>"
    if r.get("review_count"):
        yield "<h2>На проверку · признаки в имени и заголовке</h2>"
        for item in r["reviews"]:
            yield f"<article><b>{esc(item['path'])}</b><p>{esc(item['reason'])}</p>SHA-256 {esc(item['sha256'])}</article>"
    if r.get("info_count"):
        yield "<h2>Справочно · эталонные материалы и ярлыки</h2>"
        for item in r["infos"]:
            yield f"<article><b>{esc(item['path'])}</b><p>{esc(item['reason'])}</p>SHA-256 {esc(item['sha256'])}"
            if item.get("rules"):
                yield (
                    "<details><summary>Правила YARA</summary>"
                    + esc(", ".join(item["rules"]))
                    + "</details>"
                )
            yield "</article>"
    if r.get("file_checks"):
        yield "<h2>Выбранные файлы</h2>"
        for value in metrics.file_lines(r):
            yield "<p>" + esc(value) + "</p>"
    if r.get("archive_formats"):
        yield "<h2>Проверка содержимого архивов</h2>"
        yield '<div style="overflow:auto"><table style="width:100%;text-align:right"><thead><tr>'
        yield "".join("<th>" + esc(h) + "</th>" for h in metrics.FORMAT_HEADERS)
        yield "</tr></thead><tbody>"
        for fields in metrics.formats(r):
            yield "<tr>" + "".join("<td>" + esc(v) + "</td>" for v in fields) + "</tr>"
        yield "</tbody></table></div><p>" + esc(metrics.FORMAT_NOTE) + "</p>"
    if r.get("read_groups"):
        yield "<h2>Чтение и SHA-256 по размерам файлов</h2>"
        yield "<p>Рабочих потоков в пуле — " + str(int(r.get("reader_limit", 0))) + "</p>"
        yield '<div style="overflow:auto"><table style="width:100%;text-align:right"><thead><tr>'
        yield "".join("<th>" + esc(h) + "</th>" for h in metrics.PROFILE_HEADERS)
        yield "</tr></thead><tbody>"
        for fields in metrics.profile(r):
            yield "<tr>" + "".join("<td>" + esc(v) + "</td>" for v in fields) + "</tr>"
        yield "</tbody></table></div><p>" + esc(metrics.PROFILE_NOTE) + "</p>"
    for key, count in sorted(r.get("limit_counts", {}).items(), key=lambda x: -x[1]):
        yield f"<p>{esc(key)} — {int(count)}</p>"
    for label, digest in r.get("sectors", {}).items():
        yield f"<p>{esc(label)} · SHA-256 · {esc(digest)}</p>"
    for info in r["details"]:
        yield "<p>" + esc(info) + "</p>"
    for hit in r["hits"]:
        h = {k: esc(str(v)) for k, v in hit.items()}
        yield f"""<article><b>{h["name"]} · {h["method"]}</b><p>{h["kind"]} — {h["path"]}</p>
        <small>SHA-256 · {h["digest"]}</small><p>{h["note"]}</p>
        Рекомендация приложения — {h["advice"]}<br>Решение оператора — {h["action"]}</article>"""
        if hit.get("signature_status"):
            yield (
                "<p>Подпись · "
                + esc(hit["signature_status"])
                + " · Издатель · "
                + esc(hit.get("publisher") or "неизвестен")
                + "</p>"
            )
        if hit.get("category"):
            yield "<p>" + esc(hit["category"]) + "</p>"
        if len(hit.get("rules", [])) > 1:
            yield "<p>Все правила YARA · " + esc(", ".join(hit["rules"])) + "</p>"
        a = hit.get("analysis", {})
        yield f"<p>{h.get('source', '')} · {h.get('origin', '')} · {esc(analysis.summary(a))}</p>"
        if a.get("assessment_context"):
            ctx = a["assessment_context"]
            yield (
                "<p>Передано в GigaChat · тип ПО · "
                + esc(ctx["software_type"])
                + " · подпись · "
                + esc(ctx["signature_check"])
                + "</p>"
            )
        if analysis.explanation(a):
            yield "<p>" + esc(analysis.explanation(a)).replace("\n", "<br>") + "</p>"
        if a and hit.get("baseline"):
            yield f"<p>Исходное объяснение · {esc(hit['baseline'])}</p>"
        if a:
            yield (
                "<p>"
                + esc(
                    " · ".join(
                        [
                            "Класс индикатора · " + analysis.class_label(a),
                            a["severity"],
                            a["reason"],
                            *a["sources"],
                            *a.get("context", []),
                        ]
                    )
                )
                + "</p>"
            )
    if r.get("archive_issues"):
        yield "<h2>Архивы с ограничениями</h2>"
        if r.get("archive_overflow"):
            yield "<p>Показана часть архивов. Общие счётчики учитывают все ограничения.</p>"
        for path, group in r["archive_issues"].items():
            yield (
                f"<article><b>{esc(path)}</b><p>Ограничений — {int(group['issues'])} · "
                f"пропущено вложений — {int(group['members'])}</p>"
                f"Первая причина — {esc(group['first'])}</article>"
            )
    if r["errors"]:
        yield f"<h2>Ограничения · показано {len(r['errors'])} из {r['skipped']}</h2>"
        for path, reason in r["errors"]:
            yield f"<p>{esc(path)} — {esc(reason)}</p>"
    yield "</html>"


def as_html(report):
    """Сформировать полный текст протокола для сверки и тестов."""
    return "".join(html_parts(report))


def write_part(tmp, report, suffix):
    """Пометить временный файл на удаление при закрытии до синхронизации данных."""
    try:
        handle = win32file.CreateFile(
            str(tmp),
            win32file.GENERIC_WRITE | win32con.DELETE,
            0,
            None,
            win32file.CREATE_NEW,
            win32con.FILE_ATTRIBUTE_NORMAL,
            None,
        )
        try:
            win32file.SetFileInformationByHandle(handle, win32file.FileDispositionInfo, True)
            fd = msvcrt.open_osfhandle(int(handle), os.O_WRONLY | os.O_BINARY)
        except BaseException:
            handle.Close()
            raise
        raw = handle.Detach()
        try:
            with os.fdopen(fd, "w", encoding="utf8", closefd=False) as stream:
                if suffix == "json":
                    json.dump(
                        report,
                        stream,
                        ensure_ascii=False,
                        indent=2,
                        allow_nan=False,
                        sort_keys=True,
                    )
                else:
                    stream.writelines(html_parts(report))
                stream.flush()
                os.fsync(stream.fileno())
            win32file.SetFileInformationByHandle(raw, win32file.FileDispositionInfo, False)
        finally:
            os.close(fd)
    except win32file.error as exc:
        raise OSError("Не удалось записать временный файл отчёта.") from exc


def write_report(folder, report):
    """Сохранить HTML и JSON с заменой каждого файла после записи."""
    for suffix in ("json", "html"):
        dest = folder / (report["id"] + "." + suffix)
        tmp = folder / (secrets.token_hex(16) + ".tmp")
        write_part(tmp, report, suffix)
        try:
            os.replace(tmp, dest)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise


class Storage:
    """Один владелец соединения. События образуют проверяемую цепочку SHA-256."""

    def __init__(self, root, *, retry_on_open=True):
        """Подготовить каталоги и открыть хранилище с проверкой цепочки событий."""
        self.root = Path(root)
        self.lab = self.root / "Примеры"
        self.reports = self.root / "Отчёты"
        self.vault = self.root / "Карантин"
        self.demo_vault = self.lab / "Карантин"
        for folder in (self.root, self.lab, self.reports):
            folder.mkdir(exist_ok=True)
            local(folder)
        db = self.root / "events.sqlite"
        if db.exists():
            local(db)
        self.con = sqlite3.connect(db, check_same_thread=False)
        self.con.executescript("""PRAGMA trusted_schema=OFF;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS vault_pending(slot INTEGER PRIMARY KEY CHECK(slot=1),payload TEXT NOT NULL,proof BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS exports(id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,payload TEXT,chain TEXT);
        CREATE TABLE IF NOT EXISTS conf(id INTEGER PRIMARY KEY CHECK(id=1),salt BLOB,verifier BLOB);
        CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY,meta TEXT);
        CREATE TABLE IF NOT EXISTS scan_review(id TEXT PRIMARY KEY, total INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS scan_summary(
            id TEXT PRIMARY KEY, started TEXT, mode TEXT, checked INTEGER,
            hits INTEGER, skipped INTEGER, stopped INTEGER);
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,report TEXT);""")
        if not self.valid():
            raise ValueError("Нарушена цепочка журнала.")
        try:
            self.log("Запуск приложения")
            if retry_on_open:
                self.retry_exports()
        except Exception:
            self.con.close()
            raise

    def valid(self):
        """Пересчитать цепочку от первой записи и сравнить каждую контрольную сумму."""
        prev = "0" * 64
        for data, chain in self.con.execute("SELECT payload,chain FROM events ORDER BY seq"):
            if hashlib.sha256((prev + data).encode()).hexdigest() != chain:
                return False
            prev = chain
        return True

    def event(self, what, ok=True, *, status=None):
        """Связать событие с предыдущим внутри текущей транзакции."""
        payload = encode(
            [stamp(), getpass.getuser(), what, status or ("Успех" if ok else "Ошибка")]
        )
        row = self.con.execute("SELECT chain FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        chain = hashlib.sha256(((row[0] if row else "0" * 64) + payload).encode()).hexdigest()
        self.con.execute("INSERT INTO events(payload,chain) VALUES(?,?)", (payload, chain))

    def log(self, what, ok=True, *, status=None):
        """Записать отдельное событие и подтвердить транзакцию."""
        with self.con:
            self.event(what, ok, status=status)

    def try_log(self, what, ok=False):
        """Отказ журнала не должен скрывать первичную ошибку записи."""
        try:
            self.log(what, ok)
        except (OSError, sqlite3.Error):
            return False
        return True

    def recent(self):
        """Вернуть последние 500 событий от новых к старым."""
        return [
            json.loads(row[0])
            for row in self.con.execute("SELECT payload FROM events ORDER BY seq DESC LIMIT 500")
        ]

    @property
    def configured(self):
        """Проверить, задан ли пароль этого экземпляра."""
        return self.con.execute("SELECT 1 FROM conf").fetchone() is not None

    def authenticate(self, password, create=False):
        """Проверить длину и производную пароля или впервые создать запись с солью."""
        if not 12 <= len(password) <= 128:
            self.log("Недопустимая длина пароля", False)
            raise ValueError("Пароль должен содержать от 12 до 128 символов.")
        row = self.con.execute("SELECT salt,verifier FROM conf").fetchone()
        salt = row[0] if row else secrets.token_bytes(16)
        digest = hashlib.scrypt(
            password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024**2
        )
        if not row and create:
            self.con.execute("INSERT INTO conf VALUES(1,?,?)", (salt, digest))
            self.log("Создан пароль администратора приложения")
        elif not row or not hmac.compare_digest(row[1], digest):
            self.log("Пароль не принят", False)
            raise ValueError("Неверный пароль.")

    def prepare(self, db, mode, targets, start, result):
        """Подготовить единственный идентификатор и время для повторной попытки записи."""
        ident = datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(4)
        report = {
            "id": ident,
            "version": VERSION,
            "base": db.version + " / " + db.created,
            "host": platform.node(),
            "os": platform.platform(),
            "start": start,
            "end": stamp(),
            "targets": list(map(str, targets)),
            "mode": mode,
            "result": asdict(result),
        }
        if mode == "Образ сектора" and result.checked == 1:
            report["image_digest"] = result.image_digest
        return report

    def commit_report(self, report):
        """В одной транзакции сохранить сеанс, его события и запрос экспорта."""
        ident, mode, r = report["id"], report["mode"], report["result"]
        with self.con:
            self.stage(report)
            for hit in r["hits"]:
                origin = hit.get("source", "") if hit.get("method") == "YARA" else ""
                parts = ("Совпадение", hit["name"], origin, hit["path"])
                self.event(" · ".join(value for value in parts if value))
            if r.get("auto_analysis"):
                stats = r["auto_analysis"]
                self.event(analysis.auto_summary(stats))
                for reason, count in stats["reasons"].items():
                    self.event(f"Резерв · {reason} · {count}")
            if mode in ("Загрузочные секторы", "Образ сектора", "Быстрая"):
                self.event(
                    "Чтение секторов · "
                    + mode
                    + " · "
                    + str(len(r["sectors"]) or int(bool(r["image_digest"]))),
                    not any("сектор" in str(item).lower() for item in r["errors"]),
                )
            title = ("Остановлена" if r["stopped"] else "Завершена") + " проверка"
            if r["skipped"]:
                title += f" · ограничений {r['skipped']}"
            if r.get("review_count"):
                title += f" · на проверку {r['review_count']}"
            title += " · " + ident
            if r["stopped"] or r["skipped"]:
                self.event(title, status="Остановлено" if r["stopped"] else "С ограничениями")
            elif r.get("review_count"):
                self.event(title, status="На проверку")
            else:
                self.event(title)
        self.export_or_defer(ident, report)

    def finish(self, db, mode, targets, start, result):
        """Сформировать отчёт сеанса и зарегистрировать обнаруженные объекты."""
        report = self.prepare(db, mode, targets, start, result)
        self.commit_report(report)
        return report

    def stage(self, report):
        """Сохранить данные и задание на повторяемый экспорт в одной транзакции."""
        ident = report["id"]
        if (
            not isinstance(ident, str)
            or not ident
            or len(ident) > 64
            or not all(c in "0123456789abcdef-" for c in ident)
        ):
            raise ValueError("Повреждён идентификатор сеанса.")
        self.con.execute(
            "INSERT INTO scans VALUES(?,?) ON CONFLICT(id) DO UPDATE SET report=excluded.report",
            (ident, encode(report)),
        )
        self.con.execute(
            "INSERT OR REPLACE INTO scan_summary VALUES(?,?,?,?,?,?,?)", self.brief(report)
        )
        self.con.execute("INSERT OR IGNORE INTO exports VALUES(?)", (ident,))
        count = report["result"].get("review_count", 0)
        if count:
            self.con.execute("INSERT OR REPLACE INTO scan_review VALUES(?,?)", (ident, count))
        else:
            self.con.execute("DELETE FROM scan_review WHERE id=?", (ident,))

    @staticmethod
    def brief(report):
        """Выделить только поля для списка сеансов, не дублируя содержимое отчёта."""
        r = report["result"]
        return (
            report["id"],
            report["start"],
            report["mode"],
            r["checked"],
            len(r["hits"]),
            r["skipped"],
            int(r["stopped"]),
        )

    def summaries(self, limit=-1, offset=0):
        """Для старых сеансов читать полные данные только в пределах запрошенной страницы."""
        rows = self.con.execute(
            """SELECT s.id,b.started,b.mode,b.checked,b.hits,b.skipped,b.stopped
             FROM scans AS s LEFT JOIN scan_summary AS b ON b.id=s.id
             ORDER BY s.rowid DESC LIMIT ? OFFSET ?""",
            (limit, offset),
        ).fetchall()
        missing = []
        for i, row in enumerate(rows):
            if row[1] is None:
                rows[i] = self.brief(self.read(row[0]))
                missing.append(rows[i])
        if missing:
            try:
                with self.con:
                    self.con.executemany(
                        "INSERT OR IGNORE INTO scan_summary VALUES(?,?,?,?,?,?,?)", missing
                    )
            except sqlite3.Error:
                self.try_log("Не удалось сохранить сводки прежних сеансов.")
        return rows

    def review_totals(self, size, offset):
        """Получить счётчики только для видимой страницы, без чтения больших отчётов."""
        return dict(
            self.con.execute(
                """SELECT id, total FROM scan_review WHERE id IN
               (SELECT id FROM scans ORDER BY rowid DESC LIMIT ? OFFSET ?)""",
                (size, offset),
            )
        )

    def history_page(self, page, size):
        """Ограничить страницу текущей длиной истории и определить незавершённые выгрузки."""
        total = self.con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        page = min(max(0, page), max(0, (total - 1) // size))
        sessions = self.summaries(size, page * size)
        pending = {
            row[0]
            for row in self.con.execute(
                """SELECT id FROM exports WHERE id IN
                   (SELECT id FROM scans ORDER BY rowid DESC LIMIT ? OFFSET ?)""",
                (size, page * size),
            )
        }
        return page, total, sessions, pending

    def export(self, ident, report=None):
        """Считать экспорт завершённым только после записи обоих файлов."""
        local(self.reports)
        if report is None:
            report = self.read(ident)
        elif report["id"] != ident:
            raise ValueError("Отчёт не соответствует заданию экспорта.")
        write_report(self.reports, report)
        with self.con:
            self.con.execute("DELETE FROM exports WHERE id=?", (ident,))

    def retry_exports(self, cancel=None, progress=None):
        """Идти по очереди порциями, не повторять отказы в одном проходе."""
        last = 0
        processed = 0
        while True:
            tasks = self.con.execute(
                "SELECT rowid,id FROM exports WHERE rowid > ? ORDER BY rowid LIMIT 32",
                (last,),
            ).fetchall()
            if not tasks:
                break
            for _, ident in tasks:
                if cancel and cancel():
                    return self.con.execute("SELECT COUNT(*) FROM exports").fetchone()[0]
                self._retry_one(ident)
                processed += 1
                if progress and (processed == 1 or processed % 10 == 0):
                    progress(processed)
            last = tasks[-1][0]
        return self.con.execute("SELECT COUNT(*) FROM exports").fetchone()[0]

    def _retry_one(self, ident):
        """При отказе отдельного задания оставить его в очереди и перейти к следующему."""
        try:
            self.export(ident)
        except (
            OSError,
            sqlite3.Error,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            MemoryError,
        ):
            self.try_log("Отложена запись отчёта на диск")

    def save(self, report):
        """Записать отчёт в SQLite перед обновлением его представлений на диске."""
        with self.con:
            self.stage(report)
        self.export_or_defer(report["id"], report)

    def export_or_defer(self, ident, report=None):
        """При отказе записи сохранить доступ к отчёту через интерфейс."""
        try:
            self.export(ident, report)
        except (OSError, sqlite3.Error, ValueError, MemoryError):
            self.try_log("Результат сохранён в базе. Экспорт отчёта отложен.")

    def history(self):
        """Вернуть идентификаторы сеансов для списка отчётов."""
        return [r[0] for r in self.con.execute("SELECT id FROM scans ORDER BY rowid DESC")]

    def read(self, ident):
        """Загрузить отчёт и проверить соответствие его идентификатора запрошенному."""
        if not isinstance(ident, str) or not 1 <= len(ident) <= 64:
            raise ValueError("Повреждён идентификатор сеанса.")
        row = self.con.execute("SELECT report FROM scans WHERE id=?", (ident,)).fetchone()
        if not row:
            raise ValueError("Сеанс не найден.")
        report = json.loads(row[0])
        if (
            report["id"] != ident
            or Path(ident).name != ident
            or not all(c in "0123456789abcdef-" for c in ident)
        ):
            raise ValueError("Повреждён идентификатор сеанса.")
        return report

    def close(self):
        """Зарегистрировать завершение работы и закрыть базу."""
        try:
            self.try_log("Завершение работы", True)
        finally:
            self.con.close()
