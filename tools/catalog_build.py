"""Выпуск подписанных баз. Ключ сборщика защищён Windows DPAPI."""

import json
import sqlite3
import time
from datetime import date
from hashlib import file_digest, sha256
from pathlib import Path

import win32crypt
import yara
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def signing_key():
    path = Path(".work/issuer.dpapi")
    path.parent.mkdir(exist_ok=True)
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(
            win32crypt.CryptUnprotectData(path.read_bytes(), None, None, None, 1)[1]
        )
    key = Ed25519PrivateKey.generate()
    with path.open("xb") as f:
        f.write(
            win32crypt.CryptProtectData(
                key.private_bytes_raw(), "Verdict issuer", None, None, None, 1
            )
        )
    return key


def sign(key, path):
    with path.open("rb") as f:
        path.with_name(path.name + ".sig").write_bytes(key.sign(file_digest(f, "sha256").digest()))


def indicator_name(digest, source):
    """Сохранить известную принадлежность набора в имени сигнатуры."""
    group = {
        "2022/11/Emotet_hashes.txt": "Emotet",
        "2022/04/haskers-gang-zingostealer.txt": "ZingoStealer",
    }.get(source, "IOC")
    return f"Talos.{group}.{digest[:12]}"


def prepare(root):
    root.mkdir(exist_ok=True, parents=True)
    key = signing_key()
    public = key.public_key().public_bytes_raw().hex()
    Path("verdict/trust.py").write_text(
        f'"""Открытый ключ издателя базы."""\nPUBLIC = "{public}"\n', encoding="utf8"
    )
    data = Path("tools/data")
    manifest = json.loads((data / "svm06.json").read_text("utf8"))
    extension = (data / "forge.yar").read_bytes()
    packed = (data / "ember.bin").read_bytes()
    if (
        sha256(extension).hexdigest() != manifest["forge_sha256"]
        or sha256(packed).hexdigest() != manifest["ember_sha256"]
        or len(packed) != manifest["ember_count"] * 32
    ):
        raise ValueError("Повреждены дополнения SVM-06.")
    rules = (data / "rules.yar").read_bytes() + b"\n" + extension
    yara.compile(source=rules.decode(), includes=False, error_on_warning=True)
    boot_rules = (data / "boot.yar").read_text(encoding="utf8")
    yara.compile(source=boot_rules, includes=False, error_on_warning=True)
    refs = json.loads((data / "reference.json").read_text(encoding="utf8"))
    hashes = json.loads((data / "indicators.json").read_text(encoding="utf8"))
    excluded = set(hashes) | {sha256(x).hexdigest() for x in (b"", b" ", b"\n", bytes(512))}
    excluded.add("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
    selected = (packed[i : i + 32] for i in range(0, len(packed), 32))
    packed = b"".join(v for v in selected if v.hex() not in excluded)
    rev = int(time.time())
    con = sqlite3.connect(":memory:")
    con.executescript("""CREATE TABLE info(version TEXT,created TEXT, revision INTEGER,rule_hash TEXT);
    CREATE TABLE hashes(digest TEXT PRIMARY KEY,name TEXT,source TEXT);
    CREATE TABLE ember(digests BLOB NOT NULL);
    CREATE TABLE boot(digest TEXT PRIMARY KEY,name TEXT);
    CREATE TABLE sector_rules(source TEXT);
    CREATE TABLE reference(digest TEXT PRIMARY KEY,name TEXT);""")
    con.execute(
        "INSERT INTO info VALUES(?,?,?,?)",
        ("SVM-06", date.today().isoformat(), rev, sha256(rules).hexdigest()),
    )
    con.executemany(
        "INSERT INTO hashes VALUES(?,?,?)",
        ((d, indicator_name(d, f), f) for d, f in hashes.items()),
    )
    con.execute(
        "INSERT INTO hashes VALUES(?, 'Test.EICAR','EICAR')",
        ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",),
    )
    con.execute("INSERT INTO ember VALUES(?)", (packed,))
    con.executemany("INSERT INTO reference VALUES(?,?)", refs.items())
    con.execute("INSERT INTO sector_rules VALUES(?)", (boot_rules,))
    con.commit()
    db = con.serialize()
    con.close()
    from verdict.catalog import MAX_SIZE

    if len(db) + len(rules) + 72 > MAX_SIZE:
        raise ValueError("Пакет базы превышает лимит обновления.")
    for name, payload in [("signatures.sqlite", db), ("rules.yar", rules)]:
        path = root / name
        path.write_bytes(payload)
        sign(key, path)
    payload = b"VDB3" + len(db).to_bytes(4, "little") + db + rules
    (root / "Update.vdb").write_bytes(key.sign(payload) + payload)
    return key


if __name__ == "__main__":
    prepare(Path("assets"))
