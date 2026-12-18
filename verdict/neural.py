"""Встроенная оценка обнаружений. Вычисления на CPU, без сетевых и файловых действий."""

import json
import math
import re
from hashlib import sha256

from . import analysis

MODEL = "Вердикт-НС 0.27.0"
TAGS = (
    "Ransomware",
    "Backdoor",
    "Infostealer",
    "Trojan",
    "Virus",
    "IOC",
    "Loader",
    "Signal",
    "Corpus",
)
ORIGINS = {
    "file": "",
    "archive": "",
    "process": "Процесс",
    "service": "Служба",
    "run": "Run / RunOnce",
    "task": "Планировщик",
    "wmi": "WMI",
    "startup": "Автозагрузка",
}
ROLES = tuple(ORIGINS)
GROUPS = {
    "delivery": (
        "Доставка компонентов",
        "Правило содержит признаки загрузчика других компонентов.",
    ),
    "unspecified": (
        "Сигнатурный индикатор",
        "Класс угрозы не установлен. Для уточнения сверьте назначение файла и источник правила.",
    ),
    "corpus": (
        "Совпадение с образцом из выборки",
        "Хеш найден среди файлов с вредоносной меткой EMBER2024. Семейство неизвестно.",
    ),
    "damage": ("Угроза доступности данных", "Правило относится к классу программ-вымогателей."),
    "access": (
        "Удалённый доступ",
        "Правило относится к классу программ скрытого удалённого доступа.",
    ),
    "theft": ("Кража данных", "Правило относится к классу программ для похищения данных."),
    "other": (
        "Другие вредоносные программы",
        "Сработало правило для троянской или вирусной программы.",
    ),
    "indicator": (
        "Индикатор",
        "Контрольная сумма указана в публикации об инциденте. Класс объекта не установлен.",
    ),
}
LEVELS = {"medium": "средний", "high": "высокий", "critical": "критический"}
ACTIONS = {
    "hold": "Сверьте подпись издателя и исходную поставку. До выяснения обстоятельств сохраните резервную копию.",
    "archive": "Совпадение относится к вложению. Проверьте исходный архив целиком. Вложение отдельно не изолируется.",
    "active": "Проверьте основание запуска и происхождение файла. Изменения требуют решения специалиста.",
    "source": "Проверьте происхождение файла и подпись издателя. Одного совпадения недостаточно для удаления.",
}
HEADS = (tuple(GROUPS), tuple(LEVELS), tuple(ACTIONS))
HIDDEN = 16
FEATURES = TAGS + ROLES + ("in_use", "startup_entry", "yara")
SPEC = (FEATURES, HIDDEN, HEADS)


def features(tag, role):
    """Преобразовать сведения о сигнатуре и контексте в двоичные признаки."""
    if tag not in TAGS or role not in ROLES:
        raise ValueError("Неизвестный профиль")
    return [int(key in (tag, role)) for key in TAGS + ROLES] + [
        int(role in ("process", "service")),
        int(role in ("service", "run", "task", "wmi", "startup")),
        int(tag not in ("IOC", "Corpus")),
    ]


def unpack(raw, checksum):
    """Проверить структуру и целостность встроенных весов до вычисления."""
    if len(raw) > 100_000 or sha256(raw.encode()).hexdigest() != checksum:
        raise ValueError("Нарушена целостность весов")
    doc = json.loads(raw, object_pairs_hook=analysis.unique)
    if doc["spec"] != json.loads(json.dumps(SPEC)) or doc["version"] != MODEL:
        raise ValueError("Несовместимая версия весов")
    threshold = doc["threshold"]
    if type(threshold) is not float or not 0.5 <= threshold <= 1:
        raise ValueError("Недопустимый порог")
    for layer, rows, cols in (
        (doc["hidden"], HIDDEN, len(FEATURES) + 1),
        (doc["output"], sum(map(len, HEADS)), HIDDEN + 1),
    ):
        if len(layer) != rows or any(len(row) != cols for row in layer):
            raise ValueError("Ошибка размерности")
        if not all(type(v) is float and abs(v) <= 64 for row in layer for v in row):
            raise ValueError("Недопустимый вес")
    return doc


def load():
    """Взять коэффициенты из модуля в составе подписанного EXE."""
    from .neural_weights import CHECKSUM, PAYLOAD

    return unpack(PAYLOAD, CHECKSUM)


def dense(layer, vector):
    """Применить матрицу со смещением в последнем столбце."""
    return [sum(a * b for a, b in zip(row[:-1], vector, strict=True)) + row[-1] for row in layer]


def forward(weights, vector):
    """Вычислить скрытый слой и три независимых распределения softmax."""
    hidden = [math.tanh(v) for v in dense(weights["hidden"], vector)]
    logits = dense(weights["output"], hidden)
    start = 0
    probs = []
    for head in HEADS:
        values = logits[start : start + len(head)]
        peak = max(values)
        terms = [math.exp(v - peak) for v in values]
        total = sum(terms)
        probs.extend(v / total for v in terms)
        start += len(head)
    return hidden, probs


def predict(weights, vector):
    """Вернуть три прогноза и наименьший из максимумов softmax."""
    _, probs = forward(weights, vector)
    start = 0
    choices = []
    scores = []
    for head in HEADS:
        values = probs[start : start + len(head)]
        scores.append(max(values))
        choices.append(head[values.index(scores[-1])])
        start += len(head)
    return tuple(choices), min(scores)


def role_of(hit):
    """У вложения источник архива не означает запуск самого вложения."""
    if hit["kind"] == "Вложение":
        return "archive"
    if hit["kind"] != "Файл":
        return None
    return next((k for k, v in ORIGINS.items() if v == hit.get("origin", "")), None)


# Только названия из проверенного каталога. Источники и оговорки видны в карточке.
SPECIFIC = {
    "SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1": ("Ransomware", "LockBit"),
    "ESET_Kobalos_Ssh_Credential_Stealer": ("Infostealer", "Kobalos"),
    "ESET_Sparklinggoblin_Chacha20": ("Signal", "SparklingGoblin"),
    "DITEKSHEN_MALWARE_Win_Fatduke": ("Signal", "FatDuke"),
    "DITEKSHEN_MALWARE_Win_Agentteslav3": ("Infostealer", "Agent Tesla"),
}
TOKENS = {
    "ransomware": "Ransomware",
    "backdoor": "Backdoor",
    "infostealer": "Infostealer",
    "stealer": "Infostealer",
    "keylogger": "Infostealer",
    "trojan": "Trojan",
    "downloader": "Loader",
    "dropper": "Loader",
    "loader": "Loader",
}


def rule_tag(rule):
    """Брать только явный класс подписанного правила. Противоречия оставлять для ручной оценки."""
    name = rule.identifier
    if name.startswith(("Test_", "Test.")):
        return None
    if name in SPECIFIC:
        return SPECIFIC[name][0]
    meta = rule.meta
    direct = meta.get("tc_detection_type")
    if direct:
        if direct not in name.split("_"):
            return None
        return {"Downloader": "Loader", "PUA": "Signal", "Exploit": "Signal"}.get(
            direct, direct if direct in TAGS[:5] else None
        )
    if not meta.get("author") or not meta.get("source_url"):
        return None
    words = re.findall("[a-z0-9]+", (name + " " + str(meta.get("description", ""))).lower())
    tags = {TOKENS[word] for word in words if word in TOKENS}
    return next(iter(tags)) if len(tags) == 1 else "Signal"


class Advisor:
    """Привязать вход модели к снимку проверенного каталога текущей проверки."""

    def __init__(self, catalog):
        """Не принимать имя неизвестного правила за доказательство совпадения."""
        self.hashes = catalog.hashes
        self.rules = {r.identifier: rule_tag(r) for r in catalog.rules}
        self._weights = None

    @property
    def weights(self):
        """Загружать веса отдельно, чтобы резервная оценка работала при их отказе."""
        if self._weights is None:
            self._weights = load()
        return self._weights

    def profile(self, hit):
        """Проверить метод, имя и известный тип. Сам хеш не используется сетью."""
        name = hit["name"]
        role = role_of(hit)
        if not role or not re.fullmatch("[a-f0-9]{64}", hit["digest"]):
            return None
        if hit["method"] == "YARA":
            tag = self.rules.get(name)
            if tag:
                return tag, role
        if hit["method"] == "SHA-256" and self.hashes.get(hit["digest"]) == name:
            if name.startswith("Talos."):
                return "IOC", role
            if name.startswith("EMBER.Win32."):
                return "Corpus", role
        return None

    def assess(self, hit):
        """Подготовить проверенную карточку или передать управление встроенным правилам."""
        profile = self.profile(hit)
        return self.evaluate(profile)[0] if profile else None

    def evaluate(self, profile):
        """Вернуть карточку, оценку уверенности и причину отказа отдельно от прогноза."""
        (group, severity, action), score = predict(self.weights, features(*profile))
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("Недопустимая оценка")
        if score < self.weights["threshold"]:
            return None, score, "Уверенность ниже порога"
        tag, role = profile
        if not consistent(tag, role, group, action):
            return None, score, "Прогноз противоречит данным объекта"
        title, text = GROUPS[group]
        if role == "archive":
            location = "Совпадение найдено во вложении архива."
        elif role == "process":
            location = "При проверке процессов обнаружено совпадение."
        elif role != "file":
            location = "Совпадение найдено при проверке автозапуска."
        else:
            location = "Обнаружено совпадение при проверке файла."
        data = {
            "category": title,
            "description": f"{location} {text} Фактические действия объекта не установлены.",
            "severity": LEVELS[severity],
            "advice": "КАРАНТИН",
            "reason": ACTIONS[action],
            "sources": ["База"],
        }
        return (
            analysis.validate(json.dumps(data, ensure_ascii=False), ["База"], False),
            score,
            "",
        )


def consistent(tag, role, group, action):
    """Отсеять противоречия источнику и не давать совет об изоляции отдельного вложения."""
    if (
        group
        != {
            "Ransomware": "damage",
            "Backdoor": "access",
            "Infostealer": "theft",
            "Trojan": "other",
            "Virus": "other",
            "IOC": "indicator",
            "Loader": "delivery",
            "Signal": "unspecified",
            "Corpus": "corpus",
        }[tag]
    ):
        return False
    if role == "archive":
        return action == "archive"
    if role == "file":
        return action == ("source" if tag in ("IOC", "Signal") else "hold")
    return action == "active"


def minimum(profile):
    """Нижняя граница приоритета проверки по типу сигнала и месту обнаружения."""
    tag, role = profile
    if tag == "IOC":
        return "средний"
    if tag == "Corpus":
        return "высокий"
    active = role not in ("file", "archive")
    if (
        tag == "Ransomware"
        and active
        or tag == "Backdoor"
        and role in ("process", "service")
        or tag == "Infostealer"
        and role == "process"
    ):
        return "критический"
    if active or tag in ("Backdoor", "Infostealer", "Ransomware"):
        return "высокий"
    return "средний"


def resolve(advisor, hit, fallback, demo=False):
    """Применить фильтры, безопасный резерв и отдельную демонстрацию на точном учебном тексте."""
    data = {"model_version": MODEL}
    code = hit.get("indicator") or hit["name"]
    example = (
        demo
        and hit["kind"] in ("Файл", "Вложение")
        and analysis.DEMO_HASHES.get(code) == hit["digest"]
        and hit.get("method") == ("SHA-256" if code == "Test.Hash.01" else "YARA")
    )
    profile = advisor.profile(hit)
    if hit["method"] == "YARA" and len(hit.get("rules", [])) > 1:
        tags = {advisor.rules.get(key) for key in hit["rules"] + [code]}
        if None in tags or len(tags) > 1:
            return fallback, dict(data, fallback_reason="У правил разные или неизвестные классы")
    if example:
        profile = ("Backdoor", "archive" if hit["kind"] == "Вложение" else "file")
    if not profile:
        if analysis.boot_hit(hit):
            reason = "Загрузочные записи требуют ручной сверки"
        elif code.startswith("Test"):
            reason = "Для контрольного объекта действуют учебные правила"
        else:
            reason = "Для сигнатуры или контекста нет обученного профиля"
        return fallback, dict(data, fallback_reason=reason)
    tag, role = profile
    data["profile"] = tag
    data["role"] = role
    if tag == "Signal":
        data["limited"] = (
            "У правила нет однозначного класса. Модель оценивает приоритет проверки индикатора."
        )
    if code in SPECIFIC:
        data["association"] = SPECIFIC[code][1]
    try:
        answer, score, reason = advisor.evaluate(profile)
        data.update(confidence=round(score, 6), threshold=advisor.weights["threshold"])
    except Exception:
        answer, reason = None, "Ошибка проверки весов или расчёта"
    if example:
        if not answer:
            return fallback, dict(data, fallback_reason=reason)
        data.update(simulation=True, preview=answer)
        return dict(
            fallback,
            reason="Контрольная сумма учебного текста подтверждена. Прогноз ниже относится только к условному сценарию.",
        ), data
    if answer is None:
        data["fallback_reason"] = reason
        answer = dict(
            fallback,
            reason=ACTIONS[
                "archive"
                if role == "archive"
                else "active"
                if role != "file"
                else "source"
                if tag in ("IOC", "Signal")
                else "hold"
            ],
        )
    else:
        data["prediction"] = answer["severity"]
    floor = minimum(profile)
    if list(LEVELS.values()).index(floor) > list(LEVELS.values()).index(answer["severity"]):
        data["priority_rule"] = (
            "Повышен приоритет ручной проверки по типу сигнатуры и месту обнаружения."
            if role not in ("file", "archive")
            else "Повышен приоритет ручной проверки по типу сигнатуры."
        )
        answer = dict(answer, severity=floor)
    if not data.get("fallback_reason"):
        description = answer["description"]
        if code in SPECIFIC:
            description = description.replace(
                "Фактические действия объекта не установлены.",
                "Правило связано с "
                + SPECIFIC[code][1]
                + ". Принадлежность файла к этому семейству не подтверждена.",
            )
        if tag == "Signal" and "PUA" in code.split("_"):
            description = "По базе это индикатор потенциально нежелательной программы. Проверьте согласие на установку и назначение приложения."
        answer = dict(answer, description=description)
    return answer, data
