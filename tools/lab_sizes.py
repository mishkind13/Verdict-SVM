"""Проверка размеров по сохранённому отчёту 0.6 исключительно в гостевой Windows."""

import ctypes
import json
import sys
import zipfile
from pathlib import Path

from verdict.scan import local


def main():
    """Получить метаданные шести больших файлов и каталогов двух известных ZIP."""
    if not getattr(sys, "frozen", False) or Path.home().name != "Lab":
        return
    if ctypes.windll.kernel32.GetDriveTypeW(Path(sys.executable).anchor) != 5:
        return
    root = Path.home() / "Desktop" / "Verdict06" / "Данные" / "Отчёты"
    local(root)
    lines = []
    for report in root.glob("*.json"):
        if local(report).st_size > 2000000:
            continue
        r = json.loads(report.read_bytes())["result"]
        if r["checked"] != 170263:
            continue
        for name, reason in r["errors"]:
            p = Path(name)
            if not reason.startswith(
                ("Только SHA", "Внешний архив", "Превышен лимит каталога", "Объект изменился")
            ):
                continue
            try:
                size = local(p).st_size
                lines.append(f"{p.name[:42]} · {size / 2**20:.2f} МиБ")
                if p.name == "app.appx" or p.suffix == ".archive":
                    if not p.is_relative_to(Path(r"C:\Program Files\WindowsApps")):
                        continue
                    with zipfile.ZipFile(p) as z:
                        files = [i for i in z.infolist() if not i.is_dir()]
                        lines.append(
                            f"ZIP · записей {len(z.infolist())} · файлов {len(files)} · каталог {size - z.start_dir}"
                        )
                        lines.append(
                            f"Сумма {sum(i.file_size for i in files)} · макс. {max(i.file_size for i in files)} · методы {sorted({i.compress_type for i in files})}"
                        )
            except (ValueError, OSError, zipfile.BadZipFile) as exc:
                lines.append(type(exc).__name__)
    ctypes.windll.user32.MessageBoxW(
        None, "\n".join(lines) or "Нет данных", "Отчёт 0.6.0 · размеры в ВМ", 0
    )


if __name__ == "__main__":
    main()
