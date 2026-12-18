"""Воспроизводимый отбор подписей из проверенного снимка YARA Forge Core."""

import re
from hashlib import file_digest
from pathlib import Path
from zipfile import ZipFile

import yara

URL = "https://github.com/YARAHQ/yara-forge/releases/download/20261213/yara-forge-rules-core.zip"
SHA = "798f55f48546b5ee37d05b5b848ac875260d4aabb245b4b1f02976df52f337a2"
SOURCES = ("Malpedia", "SEKOIA", "DitekSHen", "Signature Base", "GCTI", "ESET")


def eligible(name):
    """Отобрать целевые правила, исключив общие признаки и группы средств администрирования."""
    if len(name) > 128:
        return False
    if name.startswith("SIGNATURE_BASE_"):
        return name.split("_")[2].upper() in {"APT", "MAL", "CRIME", "BKDR", "WEBSHELL"}
    if name.startswith("SEKOIA_"):
        return name.split("_")[1].upper() in {
            "APT",
            "RAT",
            "IMPLANT",
            "RANSOMWARE",
            "MALWARE",
            "BACKDOOR",
            "WIPER",
            "TROJAN",
            "INFOSTEALER",
            "LOADER",
            "DROPPER",
            "BOT",
            "DOWNLOADER",
            "SPYWARE",
        }
    return name.startswith(("MALPEDIA_Win_", "DITEKSHEN_MALWARE_", "ESET_", "GCTI_"))


def assemble(path):
    """Сохранить заголовки с лицензиями, авторов, ссылки и условия правил."""
    with path.open("rb") as f:
        if file_digest(f, "sha256").hexdigest() != SHA:
            raise ValueError("Подборка YARA Forge изменилась")
    with ZipFile(path) as archive:
        data = archive.read("packages/core/yara-rules-core.yar").decode("utf8")
    top, *sections = re.split(r"(?=/\*\n \* YARA Rule Set\n)", data)
    result = [top]
    for section in sections:
        repo = section.split("Repository Name: ")[1].splitlines()[0]
        if repo not in SOURCES:
            continue
        header, *rules = re.split(r"(?m)(?=^(?:private )?rule \w+)", section)
        if repo == "Malpedia":
            header = header.replace(
                "NO LICENSE SET", "CC BY-SA 4.0 https://creativecommons.org/licenses/by-sa/4.0/"
            )
        result.append(header)
        for rule in rules:
            name = rule.split()[2 if rule.startswith("private") else 1]
            if eligible(name):
                result.append(rule)
    combined = "".join(result)
    compiled = yara.compile(source=combined, includes=False, error_on_warning=True)
    for rule in compiled:
        if not rule.meta.get("author") or not rule.meta.get("source_url"):
            raise ValueError("Нет атрибуции")
        if (
            rule.identifier.startswith("MALPEDIA_")
            and rule.meta.get("malpedia_license") != "CC BY-SA 4.0"
        ):
            raise ValueError("Лицензия Malpedia")
    return combined.encode()


if __name__ == "__main__":
    Path("tools/data/forge.yar").write_bytes(assemble(Path(".work/stage25/core.zip")))
