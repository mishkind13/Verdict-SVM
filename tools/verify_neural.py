"""Проверка итоговых уровней уже выпущенной сети через тот же обработчик, что и у приложения."""

import csv
from pathlib import Path

from tools.train_neural import OUT, build_rows
from verdict import analysis as ai
from verdict import neural as nn
from verdict.catalog import Catalog


def run(target=OUT / "runtime.csv"):
    """Сохранить ответы после всех правил. Использовать после обучения в новом процессе."""
    db = Catalog(Path("assets"))
    rows, _ = build_rows(db)
    advisor = nn.Advisor(db)
    with target.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream, delimiter=";")
        writer.writerow(
            [
                "part",
                "tag",
                "role",
                "target_class",
                "target_level",
                "actual_class",
                "actual_level",
                "raw_level",
                "raised",
                "fallback",
                "reason",
            ]
        )
        for row in rows:
            ans = ai.analyze(row["hit"], ai.Settings(), lambda *_: None, advisor=advisor)
            category, level, _ = row["target"]
            writer.writerow(
                [
                    row["part"],
                    row["tag"],
                    row["role"],
                    nn.GROUPS[category][0],
                    nn.LEVELS[level],
                    ans["category"],
                    ans["severity"],
                    ans.get("prediction", ""),
                    bool(ans.get("priority_rule")),
                    ans["fallback"],
                    ans.get("fallback_reason", ""),
                ]
            )


if __name__ == "__main__":
    run()
