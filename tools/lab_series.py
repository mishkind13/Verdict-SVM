"""Искусственные сигналы для проверки границ обмена с облачным сервисом."""

import json
import re
from hashlib import sha256

from verdict import analysis as ai


def collection():
    """Два точных учебных объекта, 15 искусственных файлов и три события загрузки."""
    for name, digest in ai.DEMO_HASHES.items():
        yield {"name": name, "digest": digest, "kind": "Файл", "note": "Учебная сигнатура"}
    for index in range(18):
        sample = {
            "digest": sha256(f"Verdict-Lab-04-{index}".encode()).hexdigest(),
            "name": f"Lab.Indicator.{index + 1:02}",
            "kind": "Файл" if index % 2 else "Вложение",
            "note": "Учебный индикатор",
        }
        if index >= 15:
            sample["kind"], sample["indicator"] = [
                ("MBR", "Boot.MBR"),
                ("VBR", "Boot.VBR"),
                ("До первого раздела", "Boot.Layout"),
            ][index - 15]
        elif index % 3 == 0:
            sample.update(kind="Файл", origin="Автозагрузка")
        yield sample


def request_object(body):
    """Проверить структуру на принимающей стороне до передачи модели."""
    data = json.loads(body)
    if set(data) != {"model", "messages", "stream", "response_format"} or not ai.chat_models(
        [{"id": data["model"]}]
    ):
        raise ValueError("Формат")
    system, user = data["messages"]
    if (
        set(system) != {"role", "content"}
        or system["role"] != "system"
        or system["content"] not in (ai.PROMPT, ai.cloud_prompt(True))
        or set(user) != {"role", "content"}
        or user["role"] != "user"
    ):
        raise ValueError("Роли")
    payload = json.loads(user["content"])
    if set(payload) != {"object", "sources"} or payload["sources"] != ["База"]:
        raise ValueError("Источники")
    obj = payload["object"]
    demo = ai.DEMO_HASHES.get(obj.get("signature")) == obj.get("sha256")
    sector = obj.get("type") == "загрузочный сектор"
    required = {"sha256", "signature", "type"}
    if not demo and not sector and ("signature_check" in obj or "software_type" in obj):
        if (
            obj.get("signature_check") not in ai.SIGNATURES
            or obj.get("software_type") not in ai.SOFTWARE
        ):
            raise ValueError("Недопустимый контекст")
        required.update(("signature_check", "software_type"))
    if set(obj) != required or obj["type"] not in (
        "файл",
        "объект автозапуска",
        "загрузочный сектор",
    ):
        raise ValueError("Поля")
    if not re.fullmatch("[0-9a-f]{64}", obj["sha256"]) or not re.fullmatch(
        "[a-zA-Z0-9_.-]{1,128}", obj["signature"]
    ):
        raise ValueError("Значения")
    if any(
        s in body
        for s in (b"PrivateName", b"LabUser", b"PrivateHost", b"PrivatePath", b"SecretContent")
    ):
        raise ValueError("Обнаружена контрольная метка")
    if data["response_format"] != ai.response_format(
        demo, sector=sector, signature=obj["signature"]
    ) or system["content"] != ai.cloud_prompt(demo):
        raise ValueError("Схема генерации")
    return obj


def with_token(receiver):
    """Имитировать только авторизацию. Остальной обмен проверяет тестовый приёмник."""

    def exchange(service, **kwargs):
        if service == "oauth":
            return {"access_token": "test-access-only"}
        if service != "giga":
            raise ValueError("Неожиданный сервис")
        return receiver(service, **kwargs)

    return exchange
