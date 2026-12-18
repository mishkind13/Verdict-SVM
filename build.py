"""Воспроизводимый процесс сборки. Ключ сборщика защищён DPAPI."""

import importlib.metadata as md
import shutil
import ssl
from pathlib import Path

from PyInstaller.__main__ import run
from PySide6.QtWidgets import QApplication

from tools.catalog_build import prepare, sign, signing_key
from verdict.style import icon


def build(*, keep_catalog=False):
    """Подписать доверенные ресурсы и готовый исполняемый файл."""
    work = Path(".work") / "build"
    work.mkdir(parents=True, exist_ok=True)
    dist = Path("Сборка/1.0-AI") / "Verdict100"
    dist.mkdir(parents=True, exist_ok=True)
    app = QApplication([])
    ico = work / "verdict.ico"
    if not icon("brand", size=256).pixmap(256, 256).save(str(ico), "ICO"):
        raise RuntimeError("Не удалось создать значок.")
    app.quit()
    assets = Path("assets")
    if keep_catalog:
        from verdict.catalog import Catalog
        from verdict.trust import PUBLIC

        key = signing_key()
        if key.public_key().public_bytes_raw().hex() != PUBLIC:
            raise ValueError("Для повторного выпуска нужен исходный ключ.")
        current = Catalog(assets)
        package = current.update(assets / "Update.vdb")
        if current.revision != package.revision:
            raise ValueError("Ревизии комплекта и пакета отличаются.")
    else:
        key = prepare(assets)
    # В некоторых поставках Python модуль ssl загружает отдельный список отозванных корней.
    ssl_dir = Path(ssl.__file__).parent
    # Сборка onefile распаковывает библиотеки при каждом запуске. Окно использует
    # только Widgets с отрисовкой QPainter и стандартную платформу Windows.
    spec = work / "Verdict.spec"
    extra = [(str(p), ".") for p in sorted(ssl_dir.glob("*-rejected-cas.pem")) if p.is_file()]
    spec.write_text(
        f"""from pathlib import Path

a = Analysis(
    [{str(Path("Verdict.pyw").resolve())!r}],
    datas={extra!r},
    hiddenimports=["win32timezone"],
    excludes=["pytest", "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick",
              "PySide6.QtOpenGL", "PySide6.QtPdf", "PySide6.QtVirtualKeyboard"],
)

def required(row):
    name = Path(row[0]).as_posix().lower()
    if name.startswith("pyside6/translations/"):
        return name.endswith("_ru.qm")
    if name.startswith("pyside6/plugins/platforms/"):
        return name.endswith("/qwindows.dll")
    if name.startswith("pyside6/plugins/imageformats/"):
        return name.endswith(("/qico.dll", "/qsvg.dll", "/qjpeg.dll"))
    return name != "pyside6/opengl32sw.dll"

exe = EXE(
    PYZ(a.pure), a.scripts, [b for b in a.binaries if required(b)],
    [d for d in a.datas if required(d)], [], name="Verdict", console=False,
    disable_windowed_traceback=True, upx=False, icon=[{str(ico.resolve())!r}],
)
""",
        encoding="utf-8",
    )
    run(
        [
            "--noconfirm",
            "--clean",
            "--workpath",
            str(work / "work"),
            "--distpath",
            str(dist),
            str(spec),
        ]
    )
    for name in ("signatures.sqlite", "rules.yar"):
        for ext in ("", ".sig"):
            shutil.copyfile(assets / (name + ext), dist / (name + ext))
    shutil.copyfile(assets / "Update.vdb", dist.parent / "Update.vdb")
    sign(key, dist / "Verdict.exe")
    license_text = [Path("tools/data/sources.txt").read_text(encoding="utf8")]
    license_text.append(Path("tools/data/svm06-notices.txt").read_text(encoding="utf8"))
    license_text.append(Path("tools/data/boot-notices.txt").read_text(encoding="utf8"))
    for dep in [
        "pyinstaller",
        *Path("requirements.txt").read_text(encoding="utf8").strip().splitlines(),
    ]:
        package = md.distribution(dep.split("==")[0])
        license_text.append(
            package.name
            + " "
            + package.version
            + "   https://pypi.org/project/"
            + package.name
            + "/"
        )
        for f in package.files:
            if f.name.lower().startswith(("license", "copying", "notice")) and ".dist-info" in str(
                f
            ):
                license_text.append(f.read_text(encoding="utf8"))
    (dist / "Notices.txt").write_text("\n\n".join(license_text), encoding="utf8")


if __name__ == "__main__":
    build()
