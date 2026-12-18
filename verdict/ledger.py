"""Отложенные операции карантина и согласованное изменение отчёта, индекса и журнала."""

import hashlib
import hmac
import json
import re

from .storage import encode

TITLES = {
    "put": "Перенос файла",
    "restore": "Восстановление файла",
    "erase": "Подтверждённое удаление",
    "reserve": "Резервирование сектора",
    "image": "Выгрузка образа",
}


def proof(key, payload):
    """Связать вид операции и параметры с ключом контейнера."""
    return hmac.digest(key, b"Verdict.Operation.1\0" + payload.encode("utf-8"), "sha256")


def pending(store):
    """Получить незавершённое задание. Данные до проверки пароля только для отображения."""
    row = store.con.execute("SELECT payload,proof FROM vault_pending WHERE slot=1").fetchone()
    if not row:
        return None
    try:
        job = json.loads(row[0])
        meta = job["meta"]
        if (
            job["op"] not in TITLES
            or not re.fullmatch("[a-f0-9]{32}", meta["id"])
            or not isinstance(meta["path"], str)
            or not re.fullmatch("[a-f0-9]{32}", job["salt"])
            or not isinstance(row[1], bytes)
            or encode(job) != row[0]
        ):
            raise ValueError
        return job, row[1]
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError(
            "Повреждена запись незавершённой операции. Сохраните каталог данных."
        ) from exc


def available(store):
    """Не допускать пересекающихся изменений при незавершённом действии."""
    if pending(store):
        raise ValueError("Сначала завершите сверку в разделе «Карантин».")


def chunks(length):
    """Разбить VQR как минимум на две части с верхней границей блока 64 КиБ."""
    size = min(65536, max(1, (length + 1) // 2))
    for pos in range(0, length, size):
        yield slice(pos, min(pos + size, length))


def interrupted_erase(blob, job):
    """Признать только нулевой префикс целых блоков и неизменённый остаток."""
    checks = job.get("blocks")
    spans = list(chunks(len(blob)))
    if not checks or len(checks) != len(spans):
        return False
    tail = False
    for part, digest in zip(spans, checks, strict=True):
        data = blob[part]
        if not tail and not any(data):
            continue
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            return False
        tail = True
    return True


def start(store, op, meta, blob, key, identity=None):
    """Зафиксировать намерение до первой модификации файлов. Содержимое не сохраняется."""
    available(store)
    job = {
        "op": op,
        "meta": meta,
        "salt": blob[4:20].hex(),
        "digest": hashlib.sha256(blob).hexdigest(),
        "length": len(blob),
        "identity": identity,
    }
    if op == "erase":
        job["blocks"] = [hashlib.sha256(blob[part]).hexdigest() for part in chunks(len(blob))]
    payload = encode(job)
    with store.con:
        store.con.execute("INSERT INTO vault_pending VALUES(1,?,?)", (payload, proof(key, payload)))
        store.event("Начато · " + TITLES[op] + " · " + meta["id"])
    return job


def complete(store, job, note, decision=None, change=None, success=True):
    """Зафиксировать в SQLite связанный результат, затем обновить оба экспорта."""
    meta = job["meta"]
    ident = meta["id"]
    with store.con:
        removed = store.con.execute(
            "DELETE FROM vault_pending WHERE slot=1 AND payload=?", (encode(job),)
        )
        if removed.rowcount != 1:
            raise ValueError("Изменилась запись незавершённой операции.")
        if change == "insert":
            store.con.execute("INSERT INTO vault VALUES(?,?)", (ident, encode(meta)))
        elif change == "remove":
            cursor = store.con.execute(
                "DELETE FROM vault WHERE id=? AND meta=?", (ident, encode(meta))
            )
            if cursor.rowcount != 1:
                raise ValueError("Изменилась запись карантина.")
        update = decision and meta["kind"] == "Файл"
        if update:
            doc = store.read(meta["scan"])
            found = False
            for hit in doc["result"]["hits"]:
                if hit["path"] == meta["path"] and hit["digest"] == meta["digest"]:
                    hit["action"] = decision
                    found = True
            if not found:
                raise ValueError("Объект не найден в отчёте.")
            store.stage(doc)
        store.event(note + " · " + ident, success)
    if update:
        store.export_or_defer(meta["scan"], doc)
    return note
