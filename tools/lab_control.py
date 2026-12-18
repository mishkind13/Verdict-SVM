"""Предварительные испытания внутри Verdict-Lab. Оконная утилита отдельного DVD."""

import ctypes as ct
import json
import os
import shutil
import sys
import tempfile
import time
import zipfile
from collections import Counter
from hashlib import file_digest, sha256
from pathlib import Path
from uuid import UUID

from verdict import VERSION, analysis, metrics, publisher, scan
from verdict.catalog import Catalog
from verdict.samples import demo_catalog
from verdict.storage import stamp

TITLE = f"Вердикт-СВМ {VERSION} · контрольные коллекции"
DWORD = ct.c_uint32
PTR = ct.c_void_p


class FileInfo(ct.Structure):
    """Файловый объект WINTRUST_FILE_INFO."""

    _fields_ = [("size", DWORD), ("path", ct.c_wchar_p), ("handle", PTR), ("subject", PTR)]


class TrustData(ct.Structure):
    """Параметры WINTRUST_DATA для проверки встроенной подписи без интерфейса."""

    _fields_ = [
        ("size", DWORD),
        ("policy", PTR),
        ("sip", PTR),
        ("ui", DWORD),
        ("revocation", DWORD),
        ("choice", DWORD),
        ("file", ct.POINTER(FileInfo)),
        ("state", DWORD),
        ("handle", PTR),
        ("url", PTR),
        ("flags", DWORD),
        ("context", DWORD),
        ("settings", PTR),
    ]


def verifier():
    """Получить функцию Windows из системного каталога. Не загружать проверяемые образы."""
    dll = ct.WinDLL(str(Path(os.environ["SystemRoot"]) / "System32" / "wintrust.dll"))
    check = dll.WinVerifyTrust
    check.restype = ct.c_long
    check.argtypes = [PTR, PTR, ct.POINTER(TrustData)]
    guid = ct.create_string_buffer(UUID("00AAC56B-CD44-11D0-8CC2-00C04FC295EE").bytes_le)

    def verify(path):
        """Принять только код успеха 0. Сеть и онлайн-проверка отзыва отключены."""
        file = FileInfo(ct.sizeof(FileInfo), str(path), None, None)
        params = TrustData(
            size=ct.sizeof(TrustData), ui=2, choice=1, file=ct.pointer(file), state=0, flags=0x1000
        )
        return check(PTR(-1), guid, ct.byref(params)) == 0

    return verify


def digest(path):
    """Прочитать файл контрольной коллекции как данные."""
    scan.local(path)
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def select_windows():
    """Зафиксировать выборку до проверки. Дубликаты по содержимому исключаются."""
    verify = verifier()
    os_root = Path(os.environ["SystemRoot"])
    pf = Path(os.environ["ProgramFiles(x86)"])
    apps = [pf / "Microsoft" / app / "Application" for app in ("Edge", "EdgeWebView")]
    apps += [Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "OneDrive"]
    sources = {"Приложения": [], "Windows": [os_root / "System32", os_root / "SysWOW64", os_root]}
    for folder in apps:
        if not folder.is_dir():
            continue
        scan.local(folder)
        sources["Приложения"].append(folder)
        sources["Приложения"].extend(sorted(p for p in folder.iterdir() if p.name[0:1].isdigit()))
    records = {}
    totals = Counter()
    for name, folders in sources.items():
        limit = 1200 if name == "Windows" else 150
        for folder in folders:
            if totals[name] >= limit:
                break
            try:
                scan.local(folder)
                files = sorted(folder.iterdir())
            except (OSError, ValueError):
                continue
            for p in files:
                if totals[name] >= limit:
                    break
                if p.suffix.lower() not in (".dll", ".exe"):
                    continue
                try:
                    if not 4096 <= scan.local(p).st_size <= 2 * 1024**2:
                        continue
                    checksum = digest(p)
                    if checksum in records or not verify(p) or digest(p) != checksum:
                        continue
                except (ValueError, OSError):
                    continue
                records[checksum] = {"path": str(p), "group": name}
                totals[name] += 1
    return records, totals


def positives():
    """Испытать отдельно учебный SHA-256 и маркер YARA, включая разные варианты ZIP."""
    known = b"VERDICT-SVM-CHECK-01"
    marker = b"ordinary VERDICT-SVM-LAB-MARKER-02 text"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        expected = {}
        for i in range(10):
            for name, data, method in [("hash", known, "SHA-256"), ("marker", marker, "YARA")]:
                p = root / f"{name}-{i}.txt"
                p.write_bytes(data)
                expected[str(p)] = method
        for mode in [zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA]:
            p = root / f"set-{mode}.zip"
            with zipfile.ZipFile(p, "x", mode) as z:
                z.writestr("a.txt", known)
                z.writestr("b.txt", marker)
            expected[str(p) + " → a.txt"] = "SHA-256"
            expected[str(p) + " → b.txt"] = "YARA"
        r = scan.Scanner(demo_catalog()).run([root])
        actual = {h.path: h.method for h in r.hits}
        return {
            "expected": len(expected),
            "found": sum(actual.get(k) == m for k, m in expected.items()),
            "extra": len(set(actual) - set(expected)),
            "skipped": r.skipped,
        }


def boundaries():
    """Проверить реальные границы файлов и архивов на временных данных гостевой системы."""
    db = demo_catalog()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        scan.local(root)
        if shutil.disk_usage(root).free < 3 * 1024**3:
            raise OSError("Недостаточно места для опыта")
        p = root / "limit.txt"
        marker = b"VERDICT-SVM-LAB-MARKER-02"
        with p.open("xb") as f:
            f.seek(1024**3 - len(marker))
            f.write(marker)
        size = scan.local(p).st_size
        r = scan.Scanner(db).run([p])
        metrics.finish(r, 0)
        passed = (
            size == 1024**3
            and r.max_yara_bytes == size
            and r.checked == r.extended_yara == 1
            and not r.skipped
            and len(r.hits) == 1
            and r.hits[0].method == "YARA"
            and r.hits[0].digest == digest(p)
        )
        with p.open("ab") as f:
            f.write(b"!")
        over = scan.Scanner(db).run([p])
        refused = (
            over.hashed_bytes == 1024**3 + 1
            and over.skipped == over.hash_only == 1
            and not over.yara_files
            and not over.checked
            and not over.hits
            and "1 ГиБ" in over.errors[0][1]
        )
        z = root / "limit.zip"
        known = b"VERDICT-SVM-CHECK-01"
        overhead = 22 + sum(76 + 2 * len(name) for name in ("a", "b", "last.txt"))
        with zipfile.ZipFile(z, "x", zipfile.ZIP_STORED) as archive:
            archive.writestr("a", bytes(32 * 2**20))
            archive.writestr("b", bytes(32 * 2**20 - overhead - len(known)))
            archive.writestr("last.txt", known)
        packed = scan.Scanner(db).run([z])
        metrics.finish(packed, 0)
        accepted = (
            packed.hashed_bytes == 64 * 2**20
            and packed.checked == 4
            and not packed.skipped
            and packed.expanded_members == 3
            and len(packed.hits) == 1
            and packed.hits[0].path.endswith(" → last.txt")
            and packed.hits[0].method == "SHA-256"
        )
        with zipfile.ZipFile(z, "a") as archive:
            archive.comment = b"1"
        above = scan.Scanner(db).run([z])
        limited = (
            above.hashed_bytes == 64 * 2**20 + 1
            and above.archive_limited == above.skipped == 1
            and not above.members_checked
            and not above.hits
            and above.checked == 1
        )
        return {
            "file": passed,
            "extra_byte": refused,
            "zip": accepted,
            "zip_extra_byte": limited,
            "peak": max(r.peak_bytes, packed.peak_bytes),
            "file_bytes": size,
            "file_issues": r.limit_counts,
            "zip_issues": packed.limit_counts,
            "unpacked": packed.members_checked,
        }


def measure(base, entries):
    """Зафиксировать результат прохода и повторить хеширование после него."""
    paths = [v["path"] for v in entries.values()]
    before = time.perf_counter()
    scanner = scan.Scanner(base)
    with metrics.observe_memory(scanner.guard):
        r = scanner.run(paths)
    elapsed = time.perf_counter() - before
    metrics.finish(r, 0)
    changed = sum(digest(Path(item["path"])) != key for key, item in entries.items())
    return {
        "review": r.review_count,
        "max_sample": r.sampled_peak,
        "status": r.memory_status,
        "files": r.files_hashed,
        "yara": r.yara_files,
        "skipped": r.skipped,
        "hits": [[h.path, h.name] for h in r.hits],
        "changed": changed,
        "seconds": round(elapsed, 3),
        "rate": r.hash_mbps,
        "bytes": r.hashed_bytes,
        "hash_seconds": r.hash_seconds,
        "peak": r.peak_bytes,
    }


def signature_case(base):
    """Только имитация имени сигнатуры на подписанном файле внутри гостевой ОС."""
    path = Path(os.environ["SystemRoot"]) / "System32" / "ntoskrnl.exe"
    scanner = scan.Scanner(base)
    scanner.check(
        str(path), None, digest(path), 0, signature="SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1"
    )
    analysis.automatic(scanner.result, analysis.Settings(), base, False, lambda: False)
    item = scanner.result.hits[0]
    return {
        "signer": item.publisher,
        "confirmed": item.signature_status == publisher.CONFIRMED,
        "review": bool(item.analysis.get("review_first")),
        "advice": item.advice,
        "action": item.action,
    }


def run(base):
    """Сохранить предварительный перечень и проверить его неизменность после сканирования."""
    entries, totals = select_windows()
    if not entries:
        raise ValueError("Нет выборки")
    folder = Path.home() / "Desktop" / "Контроль100"
    folder.mkdir(exist_ok=True)
    scan.local(folder)
    manifest = json.dumps(entries, sort_keys=True, ensure_ascii=False, indent=2).encode("utf-8")
    token = sha256(manifest).hexdigest()
    filename = folder / ("Перечень-" + token[:12] + ".json")
    if not filename.exists():
        with filename.open("xb") as f:
            f.write(manifest)
    if digest(filename) != token:
        raise ValueError("Перечень изменился")
    start = stamp()
    trials = [measure(base, entries) for _ in range(3)]
    controls = positives()
    simulated = signature_case(base)
    limits = boundaries()
    successes = sum(
        t["files"] == t["yara"] == len(entries) and not (t["hits"] or t["skipped"] or t["changed"])
        for t in trials
    )
    report = {
        "manifest": token,
        "base": base.version,
        "revision": base.revision,
        "version": VERSION,
        "begin": start,
        "end": stamp(),
        "groups": dict(totals),
        "trials": trials,
        "limits": limits,
        "demo": controls,
        "simulation": simulated,
    }
    target = folder / ("Протокол-" + start.replace(":", "-") + ".json")
    with target.open("x", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    marks = {True: "да", False: "нет"}
    return "\n".join(
        [
            f"Рабочая база {base.version} · Windows {totals['Windows']} · приложения {totals['Приложения']}",
            f"Уникальных файлов с проверенной подписью — {len(entries)}",
            f"Проходов SHA-256 и YARA без совпадений, пропусков и изменений — {successes} из 3",
            f"Предупреждений по имени или формату — {sum(t['review'] for t in trials)} за три прохода",
            f"Объём каждого прохода — {trials[0]['bytes'] / 1e6:.2f} МБ",
            *(
                f"{i}. Обход {t['seconds']:.3f} с · SHA-256 {t['rate']:.2f} МБ/с · пик {t['peak'] / 1e6:.1f} МБ"
                for i, t in enumerate(trials, 1)
            ),
            "SHA-256 перечня · " + token[:24] + "…",
            "",
            f"Отдельная учебная база · ожидаемых совпадений {controls['found']} из {controls['expected']}",
            f"Дополнительных — {controls['extra']} · пропусков — {controls['skipped']}",
            "",
            f"1 ГиБ · YARA в конце файла и хеш верны — {marks[limits['file']]}",
            f"1 ГиБ + 1 байт · только SHA-256 с предупреждением — {marks[limits['extra_byte']]}",
            f"ZIP 64 МиБ · найден последний текст — {marks[limits['zip']]}",
            f"ZIP 64 МиБ + 1 байт · проверен снаружи с предупреждением — {marks[limits['zip_extra_byte']]}",
            f"Пик памяти после граничных опытов — {limits['peak'] / 1e6:.1f} МБ",
            f"Имитация YARA · {simulated['signer']} · сверка {marks[simulated['review']]}",
            simulated["advice"] + " · " + simulated["action"],
            "Перечень и протокол сохранены в папке Контроль100 на рабочем столе.",
            "Совпадения · "
            + (", ".join(sorted({name for t in trials for _, name in t["hits"]}))[:250] or "нет"),
        ]
    )


def main():
    """Запуск только с испытательного оптического диска в гостевой учётной записи."""
    if not getattr(sys, "frozen", False) or os.name != "nt":
        return
    root = Path(sys.executable).parent
    if ct.windll.kernel32.GetDriveTypeW(root.anchor) != 5 or Path.home().name != "Lab":
        return
    dialog = ct.windll.user32.MessageBoxW
    if (
        dialog(
            None,
            "Проверить подписанные файлы Windows и приложений в ВМ, затем учебные объекты и временный файл 1 ГиБ?\nРезультаты сохранятся на рабочем столе Lab.",
            TITLE,
            4,
        )
        != 6
    ):
        return
    try:
        dialog(None, run(Catalog(root)), TITLE, 0)
    except Exception as exc:
        dialog(None, "Ошибка проверки · " + type(exc).__name__, TITLE, 16)


if __name__ == "__main__":
    from verdict.decoder import internal

    if not internal():
        main()
