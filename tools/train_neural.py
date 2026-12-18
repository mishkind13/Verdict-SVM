"""Воспроизводимое обучение Вердикт-НС из подписанной базы и проектной разметки."""

import csv
import json
import math
import random
import re
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path

from verdict import analysis as ai
from verdict import neural as nn
from verdict.catalog import Catalog

OUT = Path("Проверки/0.27")
SEED = 230016
RUBRIC = Path("tools/data/triage.csv")
PARTS = ("train", "validation", "test")
# Для каждого тега два контекста оставлены на проверку и два на выбор порога.
# В основном разбиении файлы и вложения обязательно участвуют в обучении.
# В проверке устойчивости роли циклически сдвигаются, включая файлы и вложения.
HOLDOUT = {
    "Ransomware": (("run", "service"), ("process", "task")),
    "Backdoor": (("service", "startup"), ("task", "run")),
    "Infostealer": (("task", "run"), ("service", "wmi")),
    "Trojan": (("wmi", "process"), ("run", "startup")),
    "Virus": (("run", "task"), ("process", "service")),
    "IOC": (("startup", "service"), ("run", "wmi")),
    "Loader": (("wmi", "task"), ("run", "process")),
    "Signal": (("run", "process"), ("task", "startup")),
    "Corpus": (("process", "service"), ("wmi", "run")),
}
BASE_CATEGORIES = {
    "Ransomware": "damage",
    "Backdoor": "access",
    "Infostealer": "theft",
    "Trojan": "other",
    "Virus": "other",
    "Индикатор": "indicator",
    "Downloader": "delivery",
    "PUA": "unspecified",
}
BASE_LEVELS = {v: k for k, v in nn.LEVELS.items()}


def digest(buf):
    """Вернуть контрольную сумму."""
    return sha256(buf).hexdigest()


def read_labels():
    """Прочитать независимо заданную таблицу целевых меток."""
    with RUBRIC.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if tuple(r["tag"] for r in rows) != nn.TAGS:
        raise ValueError("Разметка не соответствует перечню тегов")
    labels = {}
    for row in rows:
        for role in nn.ROLES:
            target = (row["category"], *row[role].split("."))
            for key, head in zip(target, nn.HEADS, strict=True):
                if key not in head:
                    raise ValueError("Ошибочная метка")
            labels[row["tag"], role] = target
    return labels


def partition(tag, role, rotation=0):
    """Разделить пары до подбора весов и порога."""
    val, test = HOLDOUT[tag]
    role = nn.ROLES[(nn.ROLES.index(role) + rotation) % len(nn.ROLES)]
    return "validation" if role in val else "test" if role in test else "train"


def inventory(db):
    """Учитывать правила YARA по метке семейства или идентификатору, SHA-256 по публикации."""
    for r in sorted(db.rules, key=lambda r: r.identifier):
        tag = nn.rule_tag(r) or "outside"
        family = re.sub(
            "[^a-z0-9]", "", str(r.meta.get("tc_detection_name") or r.identifier).lower()
        )
        yield tag, "yara/" + family, r.identifier, "YARA", digest(r.identifier.encode()), 1
    # Для EMBER нет названий семейств. Группировка по первому байту ограничивает манифест.
    batches = defaultdict(list)
    for h, name in db.hashes.items():
        if name.startswith("EMBER.Win32."):
            batches[h[:2]].append(h)
    for key, hashes in sorted(batches.items()):
        h = min(hashes)
        yield "Corpus", "ember/" + key, db.hashes[h], "SHA-256", h, len(hashes)
    publications = defaultdict(list)
    for h, source in db.sources.items():
        if db.hashes[h].startswith("Talos."):
            publications[source].append(h)
    for source, hashes in sorted(publications.items()):
        h = min(hashes)
        # Специально именованные подборки не размножаем и не приписываем класс всем хешам.
        group = "talos/" + digest(source.encode())[:16]
        tag = "IOC"
        yield tag, group, db.hashes[h], "SHA-256", h, len(hashes)


def build_rows(db, rotation=0):
    """Получить один сценарий на уникальный вектор и манифест происхождения."""
    labels = read_labels()
    groups = defaultdict(lambda: defaultdict(list))
    manifest = []
    for tag, family, name, method, h, n in inventory(db):
        groups[tag][family].append((name, method, h, n))
    rows = []
    for tag, families in sorted(groups.items()):
        buckets = defaultdict(list)
        for i, key in enumerate(sorted(families, key=lambda x: digest(x.encode()))):
            part = (
                ("test", "validation", "train", "train")[(i + rotation) % 4]
                if tag in nn.TAGS
                else "excluded"
            )
            for name, _method, _h, n in families[key]:
                manifest.append({"part": part, "group": key, "name": name, "tag": tag, "count": n})
            buckets[part].append((key, *families[key][0][:3]))
        if tag not in nn.TAGS:
            continue
        for role in nn.ROLES:
            part = partition(tag, role, rotation)
            if not buckets[part]:
                raise ValueError("Мало независимых групп")
            key, name, method, h = buckets[part][0]
            buckets[part].append(buckets[part].pop(0))
            hit = {
                "kind": "Вложение" if role == "archive" else "Файл",
                "origin": nn.ORIGINS[role],
                "method": method,
                "name": name,
                "digest": h,
                "note": "Контрольный профиль",
            }
            rows.append(
                {
                    "part": part,
                    "group": key,
                    "tag": tag,
                    "role": role,
                    "hit": hit,
                    "target": labels[tag, role],
                    "x": nn.features(tag, role),
                }
            )
    if len({tuple(r["x"]) for r in rows}) != len(labels):
        raise ValueError("Обнаружены дубликаты векторов")
    for field in ("group", "name"):
        parts = defaultdict(set)
        for record in manifest:
            parts[record[field]].add(record["part"])
        if any(len(s) > 1 for s in parts.values()):
            raise ValueError("Пересечение частей выборки")
    return rows, manifest


def initial():
    """Случайные начальные коэффициенты Глорота, без предобученных весов."""
    rng = random.Random(SEED)

    def layer(n, m):
        scale = math.sqrt(6 / (n + m))
        return [[rng.uniform(-scale, scale) for _ in range(n)] + [0.0] for _ in range(m)]

    return {
        "hidden": layer(len(nn.FEATURES), nn.HIDDEN),
        "output": layer(nn.HIDDEN, sum(map(len, nn.HEADS))),
        "spec": nn.SPEC,
        "version": nn.MODEL,
    }


def gradient(weights, rows):
    """Средняя сумма перекрёстных энтропий трёх выходов и её производные."""
    wh, wo = weights["hidden"], weights["output"]
    g = [[0.0] * len(v) for v in wh + wo]
    loss = 0.0
    m = len(rows)
    for row in rows:
        x = row["x"]
        hidden, probs = nn.forward(weights, x)
        off = 0
        for head, key in zip(nn.HEADS, row["target"], strict=True):
            i = off + head.index(key)
            loss -= math.log(max(1.0e-200, probs[i]))
            probs[i] -= 1
            off += len(head)
        dh = [
            (1 - h * h) * sum(output[i] * delta for output, delta in zip(wo, probs, strict=True))
            for i, h in enumerate(hidden)
        ]
        for idx, delta in enumerate(dh + probs):
            vec = x if idx < len(wh) else hidden
            for i, value in enumerate(vec):
                g[idx][i] += delta * value / m
            g[idx][-1] += delta / m
    return loss / m, g


def train(rows, epochs=220):
    """Полнопакетный Adam. Отложенные примеры не участвуют в градиенте."""
    fit = [r for r in rows if r["part"] == "train"]
    val = [r for r in rows if r["part"] == "validation"]
    if not fit or not val:
        raise ValueError("Пустая выборка")
    w = initial()
    layers = w["hidden"] + w["output"]
    first, second = ([[0.0] * len(r) for r in layers] for _ in range(2))
    history = []
    for t in range(epochs + 1):
        loss, g = gradient(w, fit)
        if t % 10 == 0 or t == epochs:
            history.append(
                {"epoch": t, "loss": round(loss, 7), "validation": round(gradient(w, val)[0], 7)}
            )
        if t == epochs:
            break
        for row, d, a, b in zip(layers, g, first, second, strict=True):
            for j, item in enumerate(d):
                a[j] = 0.9 * a[j] + 0.1 * item
                b[j] = 0.999 * b[j] + 0.001 * item * item
                row[j] -= (
                    0.025
                    * (a[j] / (1 - 0.9 ** (t + 1)))
                    / (math.sqrt(b[j] / (1 - 0.999 ** (t + 1))) + 1.0e-8)
                )
    for layer in layers:
        layer[:] = [round(v, 9) for v in layer]
    w["threshold"], grid = choose_threshold(w, val)
    return w, history, grid


def accept(pred, score, row, cut):
    """Та же проверка согласованности, что у автономного советника."""
    return score >= cut and nn.consistent(row["tag"], row["role"], pred[0], pred[2])


def choose_threshold(w, validation):
    """За верный профиль +1, ошибку −2, отказ 0. При равенстве выбрать больший порог."""
    if not validation or any(r["part"] != "validation" for r in validation):
        raise ValueError("Порог подбирается только на валидационной части")
    predictions = [(r, *nn.predict(w, r["x"])) for r in validation]
    grid = []
    for i in range(50, 100):
        correct = wrong = 0
        for row, pred, score in predictions:
            if accept(pred, score, row, i / 100):
                if pred == row["target"]:
                    correct += 1
                else:
                    wrong += 1
        grid.append(
            {
                "threshold": i / 100,
                "accepted": correct + wrong,
                "correct": correct,
                "utility": correct - 2 * wrong,
            }
        )
    best = max(grid, key=lambda item: (item["utility"], item["threshold"]))
    if best["utility"] <= 0:
        raise ValueError("Нет обоснованного порога на валидации")
    return best["threshold"], grid


def metrics(truth, answers, labels):
    """Считать отказ отдельным столбцом. Он уменьшает полноту истинного класса."""
    result = {}
    matrix = [[0] * (len(labels) + 1) for _ in labels]
    for label, out in zip(truth, answers, strict=True):
        matrix[labels.index(label)][labels.index(out) if out in labels else -1] += 1
    for j, key in enumerate(labels):
        tp = matrix[j][j]
        predicted = sum(r[j] for r in matrix)
        actual = sum(matrix[j])
        result[key] = {
            "support": actual,
            "precision": tp / max(predicted, 1),
            "recall": tp / max(actual, 1),
            "f1": 2 * tp / max(actual + predicted, 1),
        }
    seen = [v["f1"] for v in result.values() if v["support"]]
    return {
        "classes": result,
        "matrix": matrix,
        "accuracy": sum(a == b for a, b in zip(truth, answers, strict=True)) / len(truth),
        "macro_f1": sum(seen) / len(seen),
    }


def evaluate(rows, w):
    """Сравнить сеть до и после отказов с действующим автономным режимом 0.22."""
    audit = []
    for r in rows:
        hit = r["hit"]
        rules = ai.analyze(hit, ai.Settings(ai.OFF), lambda *_: None)
        base = (BASE_CATEGORIES[rules["category"]], BASE_LEVELS[rules["severity"]])
        pred, score = nn.predict(w, r["x"])
        ok = accept(pred, score, r, w["threshold"])
        audit.append(
            {
                "part": r["part"],
                "group": r["group"],
                "name": hit["name"],
                "tag": r["tag"],
                "role": r["role"],
                "target": r["target"],
                "network": pred,
                "score": round(score, 9),
                "accepted": ok,
                "baseline": base,
                "final": pred[:2] if ok else base,
            }
        )
    summary = {}
    for part in PARTS:
        batch = [r for r in audit if r["part"] == part]
        record = {
            "n": len(batch),
            "accepted": sum(r["accepted"] for r in batch),
            "accepted_correct": sum(r["accepted"] and r["target"] == r["network"] for r in batch),
        }
        for idx, title in enumerate(["category", "severity", "review"]):
            expected = [r["target"][idx] for r in batch]
            modes = (
                ("network", "filtered", "baseline", "final") if idx < 2 else ("network", "filtered")
            )
            record[title] = {}
            for mode in modes:
                outputs = [
                    (r["network"][idx] if r["accepted"] else None)
                    if mode == "filtered"
                    else r[mode][idx]
                    for r in batch
                ]
                record[title][mode] = metrics(expected, outputs, nn.HEADS[idx])
        summary[part] = record
    return audit, summary


def export(w):
    """Сериализовать только числовые параметры и схему в модуль приложения."""
    raw = json.dumps(w, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    checksum = digest(raw.encode())
    nn.unpack(raw, checksum)
    module = '"""Параметры Вердикт-НС. Воспроизводятся модулем tools.train_neural."""\n\n'
    module += f'CHECKSUM = "{checksum}"\nPAYLOAD = (\n'
    module += "".join("    " + repr(raw[i : i + 92]) + "\n" for i in range(0, len(raw), 92))
    return module + ")\n", checksum


def table(path, rows):
    """Таблица с разделителями для импорта в Excel."""
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0], delimiter=";")
        writer.writeheader()
        writer.writerows(rows)


def stability(db):
    """Перенести удержанные контексты по кругу. Для каждой разбивки обучить сеть заново."""
    result = []
    for rotation in range(len(nn.ROLES)):
        rows, _ = build_rows(db, rotation)
        w, _, _ = train(rows)
        _, scores = evaluate(rows, w)
        s = scores["test"]
        result.append(
            {
                "rotation": rotation,
                "threshold": w["threshold"],
                "n": s["n"],
                "accepted": s["accepted"],
                "accepted_correct": s["accepted_correct"],
                "level_correct": round(s["severity"]["final"]["accuracy"] * s["n"]),
                "rules_correct": round(s["severity"]["baseline"]["accuracy"] * s["n"]),
            }
        )
    return result


def run():
    """Сформировать параметры и проверяемые материалы эксперимента."""
    db = Catalog(Path("assets"))
    rows, manifest = build_rows(db)
    weights, history, grid = train(rows)
    code, checksum = export(weights)
    audit, results = evaluate(rows, weights)
    OUT.mkdir(exist_ok=True, parents=True)
    table(OUT / "stability.csv", stability(db))
    table(OUT / "inventory.csv", manifest)
    table(OUT / "loss.csv", history)
    table(OUT / "threshold.csv", grid)
    table(
        OUT / "profiles.csv",
        [{k: "/".join(v) if isinstance(v, tuple) else v for k, v in r.items()} for r in audit],
    )
    (Path("verdict") / "neural_weights.py").write_bytes(code.encode())
    report = {
        "seed": SEED,
        "version": nn.MODEL,
        "weights_sha256": checksum,
        "catalog": db.version,
        "revision": db.revision,
        "features": nn.FEATURES,
        "heads": nn.HEADS,
        "threshold": weights["threshold"],
        "parameters": sum(map(len, weights["hidden"] + weights["output"])),
        "sources": Counter(r["tag"] for r in manifest),
        "rubric_sha256": digest(RUBRIC.read_bytes()),
        "results": results,
    }
    (OUT / "metrics.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(checksum, weights["threshold"], history[0], history[-1])
    for name, r in results.items():
        print(
            name,
            r["n"],
            r["accepted"],
            r["accepted_correct"],
            [(k, round(v["accuracy"], 3)) for k, v in r["severity"].items()],
        )


if __name__ == "__main__":
    run()
