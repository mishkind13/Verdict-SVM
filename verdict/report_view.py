"""Просмотр итогов проверки и поиск по сохранённым ограничениям."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QGridLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import metrics, review
from .style import button, label, row

PAGE = 50


class ResultsDialog(QDialog):
    """Отображать в памяти виджетов только одну страницу длинного списка."""

    def __init__(self, parent, result):
        """Подготовить сводку и отдельные представления архивов и пропусков."""
        super().__init__(parent)
        self.setWindowTitle("Сведения о проверке и ограничения")
        self.resize(
            min(970, self.screen().availableGeometry().width() - 60),
            min(600, self.screen().availableGeometry().height() - 90),
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 16)
        layout.setSpacing(10)
        group = result.get("archive_issues", {})
        tabs = QTabWidget()
        layout.addWidget(tabs)
        summary = QPlainTextEdit()
        summary.setReadOnly(True)
        reasons = result.get("limit_counts", {})
        info = [
            f"Длительность проверки — {metrics.elapsed_text(result.get('elapsed', 0))}",
            *metrics.lines(result),
            f"Крупных файлов — {result.get('large_scanned', 0)} · только SHA-256 — {result.get('hash_only', 0)}",
            f"Сохранено подробностей — {len(result['errors'])} из {result['skipped']}",
        ]
        if reasons:
            info.append("Причины ограничений")
            info.extend(
                f"{count} · {key}" for key, count in sorted(reasons.items(), key=lambda x: -x[1])
            )
        info.extend(result["details"])
        summary.setPlainText("\n\n".join(info))
        tabs.addTab(summary, "Сводка")
        if result.get("review_count"):
            page = DetailPage(
                list(review.rows(result)), result["review_count"] > len(result["reviews"])
            )
            page.layout().insertWidget(
                0,
                label(
                    "Проверьте происхождение файла. Эти признаки сами по себе не подтверждают заражение.",
                    "dim",
                    True,
                ),
            )
            tabs.addTab(page, f"На проверку · {result['review_count']}")
        if result.get("info_count"):
            page = DetailPage(
                list(review.rows(result, "infos")), result["info_count"] > len(result["infos"])
            )
            tabs.addTab(page, f"Справочно · {result['info_count']}")
        if result.get("file_checks"):
            checks = QPlainTextEdit()
            checks.setReadOnly(True)
            checks.setPlainText("\n\n".join(metrics.file_lines(result)))
            tabs.addTab(checks, "Файлы")
        archive_rows = [
            (
                path,
                f"Ограничений — {item['issues']} · пропущено вложений — {item['members']}\nПервая причина — {item['first']}",
            )
            for path, item in sorted(group.items(), key=lambda pair: -pair[1]["issues"])
        ]
        tabs.addTab(
            DetailPage(archive_rows, bool(result.get("archive_overflow")), True),
            f"Архивы с ограничениями · {len(group)}",
        )
        tabs.addTab(
            DetailPage(result["errors"], len(result["errors"]) < result["skipped"]),
            f"Пропуски · {result['skipped']}",
        )
        if result.get("read_groups"):
            tabs.addTab(ReadProfile(result), "Скорость")
        if result.get("archive_formats"):
            tabs.addTab(FormatProfile(result), "Форматы")
        close = button("Закрыть", self.accept)
        close.setAutoDefault(False)
        row(layout, label("Ctrl+Tab · следующая вкладка", "dim"), None, close)
        tabs.tabBar().setFocus()


class FormatProfile(QWidget):
    """Сводка чтения архивов с учётом вложенных контейнеров."""

    def __init__(self, result):
        """Сопоставить результаты по форматам для текущего или сохранённого сеанса."""
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 15, 14, 10)
        outer.setSpacing(14)
        title = QLabel("Проверка содержимого архивов")
        title.setStyleSheet("font-size:17px;font-weight:600;color:#f0f3f9")
        outer.addWidget(title)
        outer.addWidget(
            label(
                f"Архивов — {result['archives_seen']}   ·   Прочитано вложений — {result['members_checked']}   ·   Пропущено вложений — {result['members_skipped']}",
                "dim",
                True,
            )
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(0)
        grid.setVerticalSpacing(3)
        rows = list(metrics.formats(result))
        for i, values in enumerate([metrics.FORMAT_HEADERS, *rows]):
            for j, text in enumerate(values):
                cell = QLabel(text)
                cell.setTextFormat(Qt.PlainText)
                cell.setAlignment(Qt.AlignVCenter | (Qt.AlignLeft if not j else Qt.AlignRight))
                bg = "#353740" if not i else ("#292a31" if i % 2 else "#24252b")
                color = "#e3e7ed"
                if i and j == 2:
                    bg, color = ("#463725", "#ffd088") if int(text) else ("#223e38", "#97e8c8")
                cell.setStyleSheet(
                    f"background:{bg};padding:10px 9px;color:{color};font-weight:{600 if not i or j in (0, 2) else 400}"
                )
                grid.addWidget(cell, i, j)
        outer.addLayout(grid)
        outer.addWidget(label(metrics.FORMAT_NOTE, "dim", True))
        if any(int(r[2]) for r in rows):
            outer.addWidget(
                label(
                    "Причины и пути перечислены на вкладках «Архивы с ограничениями» и «Пропуски».",
                    "dim",
                    True,
                )
            )
        outer.addStretch()


class ReadProfile(QWidget):
    """Показать распределение времени по размерам отдельных файлов."""

    def __init__(self, result):
        """Сопоставить затраты потоков с объёмом чтения и фактическим временем."""
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 15, 14, 10)
        outer.setSpacing(12)
        title = QLabel("Чтение и SHA-256 по размерам файлов")
        title.setStyleSheet("font-size:17px;font-weight:600;color:#f0f3f9")
        outer.addWidget(title)
        speed = result.get("hash_mbps", 0)
        duration = result.get("hash_seconds", 0)
        workers = result.get("reader_limit", 0)
        outer.addWidget(
            label(
                f"{speed:.2f} МБ/с  ·  время без перекрытий {metrics.duration(duration)}  ·  до {workers} рабочих потоков",
                "dim",
            )
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(0)
        grid.setVerticalSpacing(3)
        rows = list(metrics.profile(result))
        for i, values in enumerate([metrics.PROFILE_HEADERS, *rows]):
            for j, text in enumerate(values):
                cell = QLabel(text)
                cell.setTextFormat(Qt.PlainText)
                cell.setAlignment(Qt.AlignVCenter | (Qt.AlignLeft if j == 0 else Qt.AlignRight))
                bg = "#353740" if not i else ("#292a31" if i % 2 else "#24252b")
                cell.setStyleSheet(
                    f"background:{bg};padding:8px 6px;color:#e3e7ed;font-weight:{600 if not i else 400}"
                )
                if i and j == 5:
                    share = float(text.split()[0]) / 100
                    if share > 0:
                        cell.setStyleSheet(
                            f"background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #315a7d,stop:{min(share, 0.999)} #315a7d,stop:{min(share + 0.001, 1)} #272933,stop:1 #272933);padding:8px 6px;color:#e3edf8;font-weight:600"
                        )
                grid.addWidget(cell, i, j)
        grid.setColumnStretch(0, 2)
        grid.setColumnStretch(5, 2)
        outer.addLayout(grid)
        outer.addWidget(label(metrics.PROFILE_NOTE, "dim", True))
        outer.addStretch()


class DetailPage(QWidget):
    """Поиск без регулярных выражений по пути и описанию, фильтр причин и навигация."""

    def __init__(self, rows, partial, archives=False):
        """Сохранить пары строк из отчёта, не обращаясь к файлам повторно."""
        super().__init__()
        self.rows = rows
        self.partial = partial
        self.filtered = rows
        self.page = 0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 10, 0, 0)
        self.query = QLineEdit()
        self.query.setPlaceholderText("Поиск по пути или описанию")
        self.query.setClearButtonEnabled(True)
        self.query.setMaxLength(320)
        self.reason = QComboBox()
        self.reason.setMaximumWidth(360)
        self.reason.addItem("Все причины")
        if not archives:
            self.reason.addItems(sorted({reason for _, reason in rows}))
        self.reason.setVisible(not archives)
        row(layout, self.query, self.reason)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        layout.addWidget(self.text)
        self.status = label("", "dim")
        self.back = button("Назад", lambda: self.display(self.page - 1))
        self.next = button("Далее", lambda: self.display(self.page + 1))
        for b in (self.back, self.next):
            b.setAutoDefault(False)
        row(layout, self.status, None, self.back, self.next)
        self.query.textChanged.connect(self.apply_filter)
        self.reason.currentIndexChanged.connect(self.apply_filter)
        self.display(0)

    def apply_filter(self):
        """Применить обе части фильтра и вернуться на первую страницу."""
        token = self.query.text().strip().casefold()
        reason = self.reason.currentText() if self.reason.currentIndex() > 0 else None
        self.filtered = [
            (p, r)
            for p, r in self.rows
            if (reason is None or r == reason) and (token in p.casefold() or token in r.casefold())
        ]
        self.display(0)

    def display(self, page):
        """Обновить диапазон строк, кнопки и предупреждение об усечении."""
        count = len(self.filtered)
        self.page = min(max(0, page), max(0, (count - 1) // PAGE))
        start = self.page * PAGE
        stop = min(count, start + PAGE)
        self.back.setEnabled(start > 0)
        self.next.setEnabled(stop < count)
        content = "\n\n".join(f"{p}\n{r}" for p, r in self.filtered[start:stop])
        self.text.setPlainText(content or ("Совпадений нет" if self.rows else "Нет записей"))
        summary = f"Показано {start + 1}–{stop} из {count}" if count else "Нет записей"
        self.status.setText(summary + (" · Список неполный" if self.partial else ""))
