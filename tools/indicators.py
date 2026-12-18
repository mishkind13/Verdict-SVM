"""Импорт только текстовых правил и явных индикаторов SHA-256 из локальных ZIP."""

import json
import re
from hashlib import file_digest, sha256
from pathlib import Path
from zipfile import ZipFile

import yara

DATA = Path("tools/data")


def verified_list(data, spec):
    """Импортировать только строки, целиком состоящие из SHA-256."""
    if sha256(data).hexdigest() != spec["sha256"]:
        raise ValueError("Подборка индикаторов изменилась. Требуется сверка.")
    values = {
        line.strip().lower()
        for line in data.decode().splitlines()
        if re.fullmatch("[a-fA-F0-9]{64}", line.strip())
    }
    if len(values) != spec["count"]:
        raise ValueError("Изменилось число контрольных сумм.")
    return sorted(values)


def extract(talos, rl):
    """Проверить оба архива перед чтением их содержимого."""
    manifest = json.loads((DATA / "feeds.json").read_text("utf8"))
    for name, path in (("talos", talos), ("rl", rl)):
        with Path(path).open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != manifest[name]:
                raise ValueError("Непроверенный архив индикаторов.")
    DATA.mkdir(exist_ok=True, parents=True)
    records = {}
    with ZipFile(talos) as z:
        a = z.comment.decode("ascii")
        for n in z.namelist():
            if not n.endswith(".json") or z.getinfo(n).file_size > 8000000:
                continue
            try:
                doc = json.loads(z.read(n))
            except ValueError:
                continue
            for obj in doc.get("objects", []):
                if obj.get("type") != "indicator" or obj.get("revoked") or obj.get("valid_until"):
                    continue
                m = re.fullmatch(
                    r"\[file:hashes.SHA256 = '([0-9a-fA-F]{64})'\]", obj.get("pattern", "")
                )
                if m:
                    digest = m[1].lower()
                    source = n.split("/", 1)[1]
                    if re.fullmatch(r"[A-Za-z0-9_./-]+", source):
                        records[digest] = source
        # Только согласованные текстовые подборки из закреплённого снимка.
        for name, spec in manifest["lists"].items():
            data = z.read("IOCs-main/" + name)
            for digest in verified_list(data, spec):
                records.setdefault(digest, name)
        license_a = z.read("IOCs-main/LICENSE").decode()
    for empty in (b"", b" ", b"\n", bytes(512)):
        records.pop(sha256(empty).hexdigest(), None)
    with ZipFile(rl) as z:
        b = z.comment.decode("ascii")
        rules = "\n".join(
            z.read(n).decode("utf-8-sig").replace("\r\n", "\n")
            for n in z.namelist()
            if n.endswith(".yara") and "/Linux" not in n and "blocklist" not in n
        )
        parsed = yara.compile(source=rules, includes=False, error_on_warning=True)
        if not all(
            r.meta.get("status") == "RELEASED" and r.meta.get("sharing") == "TLP:WHITE"
            for r in parsed
        ):
            raise ValueError("Нужно проверить статус правил.")
        license_b = z.read("reversinglabs-yara-rules-develop/LICENSE").decode()
    (DATA / "rules.yar").write_bytes(rules.encode())
    (DATA / "indicators.json").write_text(
        json.dumps(records, sort_keys=True, indent=1), encoding="utf8"
    )
    (DATA / "sources.txt").write_text(
        f"Cisco Talos · STIX SHA-256, текстовые подборки SHA-256\n{chr(10).join(manifest['lists'])} · CC0-1.0\nhttps://github.com/Cisco-Talos/IOCs/tree/{a}\n\nReversingLabs · YARA · MIT\nhttps://github.com/reversinglabs/reversinglabs-yara-rules/tree/{b}\n\n"
        + license_b
        + "\n"
        + license_a,
        encoding="utf8",
    )
    print(len(records), len(list(parsed)))


if __name__ == "__main__":
    extract(".work/talos.zip", ".work/rl.zip")
