"""Контроль служебной утилиты на синтетических сеансах."""

import json
import sqlite3

import pytest

from tools.lab_reports import review
from verdict import metrics
from verdict.samples import demo_catalog
from verdict.scan import Scanner
from verdict.storage import Storage


@pytest.mark.parametrize("damage", ["none", "json", "html", "event", "both", "extra", "missing"])
def test_verify_exports(tmp_path, damage):
    p = tmp_path / "text.txt"
    p.write_bytes(b"sample")
    root = tmp_path / "lab"
    db = demo_catalog()
    with_storage = Storage(root)
    try:
        r = Scanner(db).run([p])
        metrics.finish(r, 0)
        doc = with_storage.finish(db, "Выборочная", [p], "start", r)
        if damage == "both":
            doc["result"]["files_hashed"] += 1
            with_storage.save(doc)
    finally:
        with_storage.close()
    folder = root / "Отчёты"
    if damage == "none":
        before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
        assert "Расхождений в отчётах не найдено" in review(root)
        assert before == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
        return
    if damage == "json":
        doc["mode"] = "Ошибка"
        next(folder.glob("*.json")).write_text(json.dumps(doc))
    if damage == "html":
        next(folder.glob("*.html")).write_text("no data")
    if damage == "event":
        con = sqlite3.connect(root / "events.sqlite")
        con.execute("UPDATE events SET chain='a'")
        con.commit()
        con.close()
    if damage == "extra":
        (folder / "extra.json").write_text("{}")
    if damage == "missing":
        next(folder.glob("*.json")).unlink()
    with pytest.raises((OSError, ValueError)):
        review(root)
