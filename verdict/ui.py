"""Основное окно и фоновые операции. Параметры запуска не обрабатываются."""

import re
import sqlite3
import sys
from collections import deque
from pathlib import Path
from threading import Event, Lock

from PySide6.QtCore import QEventLoop, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from . import VERSION, ledger, metrics, system, vault
from . import analysis as ai
from .report_view import ResultsDialog
from .samples import demo_catalog, examples
from .scan import LIMIT, Scanner, local
from .storage import WRITE_ERROR, require_space, stamp
from .style import (
    STYLE,
    Choice,
    button,
    card,
    dark_caption,
    divider,
    empty_hint,
    fill,
    group,
    icon,
    label,
    row,
    table,
    tile,
)

BLOCKED = "Проверка заблокирована. В настройках установите подписанный пакет базы."


PREVIEW_LIMIT = 50


class LiveRows:
    """Передавать в окно только неизменяемые строки без содержимого и объектов отчёта."""

    def __init__(self):
        """Ограничить очередь даже при тысячах совпадений за один интервал."""
        self.lock = Lock()
        self.rows = deque(maxlen=PREVIEW_LIMIT)
        self.counts = None

    def append(self, checked, skipped, found, finding):
        """Рабочий поток обновляет только последние строки и соответствующие счётчики."""
        with self.lock:
            self.rows.appendleft((finding.path, finding.name, finding.kind, "Ожидает итога"))
            self.counts = (checked, skipped, found)

    def take(self):
        """Вернуть согласованный снимок только при наличии новых совпадений."""
        with self.lock:
            if self.counts is None:
                return None
            counts, self.counts = self.counts, None
            return counts, tuple(self.rows)


class Job(QThread):
    """Фоновая операция с сигналами прогресса и возможностью остановки."""

    progress = Signal(int, int, int, str)
    exported = Signal(int)
    first_hit = Signal()

    def __init__(self, task):
        """Подготовить задание и событие кооперативной отмены."""
        super().__init__()
        self.task = task
        self.error = ""
        self.stop = Event()
        self.live = LiveRows()
        self.analyzing = False
        self.value = None

    def run(self):
        """Выполнить операцию и передать результат или безопасное описание сбоя."""
        try:
            self.value = self.task(self)
        except ValueError as exc:
            self.error = str(exc)
        except (sqlite3.Error, OSError):
            self.error = WRITE_ERROR
        except Exception as exc:
            self.error = (
                "Операция не завершена. Проверьте доступ к файлам. Код ошибки — "
                + type(exc).__name__
            )
        finally:
            self.task = None


RESULT_PAGE = 250
HISTORY_PAGE = 100


class Window(QWidget):
    """Проверка начинается только по явной команде пользователя в окне."""

    def __init__(self, db, store, *, blocked=False):
        """Настроить страницы, навигацию и состояние нового сеанса."""
        super().__init__()
        self.db = db
        self.blocked = blocked
        self.ai = ai.Settings()
        self.startup_seconds = 0.0
        self.unsaved = None
        self.admin = system.elevated()
        self.store = store
        self.job = None
        self.paths = []
        self.hashes = []
        self.records = {}
        self.targets = []
        self.mode = "Выборочная"
        self.report = None
        self.locked = False
        self.setWindowTitle("Вердикт-СВМ  ·  Учебная версия")
        self.setWindowIcon(icon("brand"))
        self.setObjectName("shell")
        self.setAttribute(Qt.WA_StyledBackground)
        if not self.styleSheet() and not QApplication.instance().styleSheet():
            self.setStyleSheet(STYLE)
        screen = self.screen().availableGeometry()
        self.resize(
            min(1200, max(900, screen.width() - 48)), min(760, max(620, screen.height() - 68))
        )
        self.setMinimumSize(880, 610)
        main = QHBoxLayout(self)
        main.setContentsMargins(10, 10, 10, 10)
        main.setSpacing(10)
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(184)
        nav = QVBoxLayout(side)
        nav.setContentsMargins(10, 15, 10, 15)
        nav.setSpacing(3)
        brand = row(nav, tile("brand", 30), label("Вердикт-СВМ", "brand"), None)
        brand.setContentsMargins(6, 0, 0, 0)
        brand.setSpacing(8)
        nav.addSpacing(12)
        self.nav = []
        self.pages = QStackedWidget()
        self.pages.setObjectName("workspace")
        main.addWidget(side)
        main.addWidget(self.pages, 1)
        for i, (name, key, build) in enumerate(
            [
                ("Проверка", "scan", self.home),
                ("Карантин", "lock", self.quarantine),
                ("Отчёты", "report", self.history),
                ("Журнал", "log", self.journal),
                ("Настройки", "settings", self.settings),
            ]
        ):
            b = button("   " + name, lambda checked=False, n=i: self.goto(n))
            b.setCheckable(True)
            b.setShortcut("Ctrl+" + str(i + 1))
            b.setIcon(icon(key))
            b.setIconSize(QSize(17, 17))
            nav.addWidget(b)
            self.nav.append(b)
            page = QWidget()
            self.pages.addWidget(page)
            layout = QVBoxLayout(page)
            layout.setContentsMargins(21, 16, 21, 13)
            layout.setSpacing(10)
            heading = row(layout, label(name, "title"), None)
            if i == 0:
                self.demo = button("Учебный пример", self.demo_run)
                self.demo.setIcon(icon("demo"))
                self.demo.setIconSize(QSize(17, 17))
                self.demo.setShortcut("F6")
                self.demo.setToolTip("Создать и проверить безопасные примеры  ·  F6")
                heading.addWidget(self.demo)
            divider(layout)
            build(layout)
        nav.addStretch()
        for symbol, title, color in [
            ("user", "Администратор" if self.admin else "Ограниченные права", "#a5adbf"),
            ("check", "Подпись проверена", "#80c4fc"),
        ]:
            glyph = label("")
            glyph.setPixmap(icon(symbol, color).pixmap(15, 15))
            caption = label(title, "small")
            if symbol == "check":
                self.signature_label = caption
                self.signature_icon = glyph
                if blocked:
                    caption.setText("Ошибка базы")
                    glyph.setPixmap(icon("disk", "#ffc27a").pixmap(15, 15))
            line = row(nav, glyph, caption, None)
            line.setSpacing(6)
            line.setContentsMargins(4, 1, 0, 1)
        nav.addSpacing(5)
        divider(nav, 4)
        nav.addSpacing(4)
        self.nav_base = label("  База  ·  " + db.version, "dim")
        nav.addWidget(self.nav_base)
        self.nav_date = label("  " + db.created + "    ·    v" + VERSION, "dim")
        nav.addWidget(self.nav_date)
        self.network = label("  " + self.ai.mode, "dim", True)
        nav.addWidget(self.network)
        self.recovery_state()
        self.goto(1 if self.locked else 4 if blocked else 2 if self.outstanding else 0)

    def showEvent(self, event):
        """Согласовать системную строку заголовка с фоном приложения."""
        super().showEvent(event)
        dark_caption(self)

    def home(self, layout):
        """Сгруппировать режимы и выбор объектов. Результат занимает отдельное представление."""
        self.chooser = QWidget()
        choices = QVBoxLayout(self.chooser)
        choices.setContentsMargins(0, 0, 0, 0)
        choices.setSpacing(7)
        system_rows = group(choices, "Проверка системы")
        self.modes = []
        self.keys = []
        for i, (mode, key, caption) in enumerate(
            (
                (system.QUICK, "bolt", "Процессы, автозагрузка и системные папки"),
                (system.FULL, "disk", "Все локальные и съёмные диски"),
                (system.BOOT, "boot", "Чтение MBR и VBR с правами администратора"),
            )
        ):
            b = Choice(
                system_rows,
                key,
                mode,
                caption,
                f"F{i + 7}",
                lambda checked=False, t=mode: self.system_mode(t),
                True,
            )
            self.modes.append(b)
        choices.addSpacing(2)
        paths = group(choices, "Выборочная проверка")
        self.files = Choice(
            paths, "files", "Файлы", "Один или несколько файлов", "Ctrl+O", self.pick_files
        )
        self.folder = Choice(
            paths, "folder", "Папка", "Каталог со всеми вложенными папками", "", self.pick_dir
        )
        self.boot = Choice(
            paths,
            "image",
            "Образ сектора",
            "Файл BIN или IMG размером 512 байт",
            "Ctrl+B",
            self.pick_boot,
        )
        for key, control in zip(
            ("F7", "F8", "F9", "Ctrl+O", "Ctrl+B"),
            [*self.modes, self.files, self.boot],
            strict=True,
        ):
            shortcut = QShortcut(QKeySequence(key), self.pages.widget(0))
            shortcut.activated.connect(control.click)
            self.keys.append(shortcut)
        layout.addWidget(self.chooser, 6)
        self.overview = label("Сводка", "section")
        layout.addWidget(self.overview)
        self.summary = QHBoxLayout()
        self.summary.setSpacing(10)
        layout.addLayout(self.summary, 2)
        current = card(self.summary)
        self.pick_title = label("Текущая проверка", "heading")
        current.addWidget(self.pick_title)
        self.info = label("Выберите режим или укажите объект.", "dim", True)
        self.info.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        current.addWidget(self.info)
        current.addStretch()
        self.start = button("Начать проверку", self.begin, "primary")
        self.start.setEnabled(False)
        self.back = button("К выбору", self.new_scan)
        self.back.setIcon(icon("back"))
        self.back.setToolTip("Выбрать другой режим или объект")
        row(current, self.start, self.back, None)
        latest = card(self.summary)
        self.last_card = latest.parentWidget()
        self.summary.setStretch(0, 1)
        self.summary.setStretch(1, 1)
        latest.addWidget(label("Последняя проверка", "heading"))
        self.latest = label("", "dim", True)
        latest.addWidget(self.latest)
        latest.addStretch()
        self.all_reports = button("Все отчёты", lambda: self.goto(2))
        self.all_reports.setIcon(icon("report"))
        row(latest, self.all_reports, None)
        self.output = QWidget()
        output = QVBoxLayout(self.output)
        output.setContentsMargins(0, 0, 0, 0)
        output.setSpacing(10)
        layout.addWidget(self.output, 6)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setValue(0)
        output.addWidget(self.bar)
        self.state = label("Ожидание", "heading")
        self.timing = None
        self.pulse = QTimer(self)
        self.pulse.setInterval(metrics.INTERVAL_MS)
        self.pulse.timeout.connect(self.refresh_elapsed)
        self.stats = label("", "dim", True)
        self.stats.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        row(output, self.state, None, self.stats)
        self.hit_offset = 0
        self.pager = QWidget()
        pages = QHBoxLayout(self.pager)
        pages.setContentsMargins(0, 0, 0, 0)
        self.hit_range = label("", "dim")
        self.earlier = button("Назад", lambda: self.show_hits(self.hit_offset - RESULT_PAGE))
        self.later = button("Далее", lambda: self.show_hits(self.hit_offset + RESULT_PAGE))
        self.earlier.setShortcut("Alt+Left")
        self.later.setShortcut("Alt+Right")
        self.earlier.setToolTip("Предыдущие совпадения · Alt+←")
        self.later.setToolTip("Следующие совпадения · Alt+→")
        pages.addWidget(self.hit_range)
        pages.addStretch()
        pages.addWidget(self.earlier)
        pages.addWidget(self.later)
        output.addWidget(self.pager)
        self.pager.hide()
        self.results = table(output, ["Объект", "Совпадение", "Тип", "Решение"], 0)
        self.empty = QWidget(self.results.viewport())
        self.empty.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.empty.setStyleSheet("background:transparent")
        from PySide6.QtWidgets import QGridLayout

        overlay = QGridLayout(self.results.viewport())
        overlay.addWidget(self.empty, 0, 0, Qt.AlignCenter)
        hint = QVBoxLayout(self.empty)
        hint.setSpacing(6)
        glyph = label("")
        glyph.setPixmap(icon("scan", "#80b9e6").pixmap(38, 38))
        hint.addWidget(glyph, 0, Qt.AlignCenter)
        self.empty_title = label("Здесь появятся результаты", "heading")
        hint.addWidget(self.empty_title, 0, Qt.AlignCenter)
        self.empty_sub = label("Для знакомства со сканером нажмите «Учебный пример».", "dim")
        hint.addWidget(self.empty_sub, 0, Qt.AlignCenter)
        self.results.cellDoubleClicked.connect(self.details)
        self.details_btn = button("Карточка", self.details)
        self.details_btn.setShortcut("F4")
        self.skips = button("Ограничения", self.limits)
        self.skips.setShortcut("F5")
        self.skips.setToolTip("Показать причины пропусков · F5")
        self.isolate = button("В карантин", self.put, "primary")
        self.isolate.setShortcut("Ctrl+I")
        self.analyze = button("Анализ", self.advice)
        self.analyze.setShortcut("F3")
        self.image_btn = button("Копия MBR", self.image_copy)
        self.image_btn.hide()
        row(output, self.details_btn, self.analyze, self.skips, None, self.image_btn, self.isolate)
        self.results.itemSelectionChanged.connect(self.selection)
        self.selection()
        self.notice = label(self.initial_notice(), "dim", True)
        layout.addWidget(self.notice)
        self.show_output(False)

    def show_output(self, active):
        """Менять представление в той же вкладке, сохраняя горячие клавиши и состояние."""
        self.output.setVisible(active)
        self.chooser.setVisible(not active)
        self.last_card.setVisible(not active)
        self.overview.setVisible(not active)
        self.back.setVisible(active)
        if not active:
            records = self.store.summaries(1)
            text = "Сохранённых отчётов пока нет."
            if records:
                _, stamp, mode, checked, hits, skipped, stopped = records[0]
                state = "Остановлено" if stopped else mode
                date = ".".join(reversed(stamp[:10].split("-")))
                text = f"{state}  ·  {date}  {stamp[11:16]}\nПроверено {checked:,}  ·  Совпадений {hits}  ·  Пропусков {skipped}".replace(
                    ",", " "
                )
                review = self.store.review_totals(1, 0).get(records[0][0])
                if review:
                    text += f"  ·  На проверку {review}"
            self.latest.setText(text)

    def new_scan(self):
        """Вернуться к выбору целей без запуска или удаления предыдущего отчёта."""
        if self.job or self.unsaved:
            return
        self.report = None
        self.records = {}
        self.targets = []
        self.mode = "Выборочная"
        self.results.setRowCount(0)
        self.selection()
        self.pick_title.setText("Текущая проверка")
        self.info.setText("Выберите режим или укажите объект.")
        self.start.setText("Начать проверку")
        self.start.setEnabled(False)
        self.notice.setText(self.initial_notice())
        for option in self.modes:
            option.setChecked(False)
        self.show_output(False)
        self.modes[0].setFocus()

    def initial_notice(self):
        """Показывать состояние базы и ограничения доступа при выборе режима."""
        if self.blocked:
            return BLOCKED
        if self.db.age > 3:
            return f"Базе {self.db.age} дн. Обновите базу. Совпадения не доказывают заражение."
        return (
            "Права администратора"
            if self.admin
            else "Системные каталоги и чтение дисков требуют прав администратора Windows."
        )

    def quarantine(self, layout):
        """Построить список контейнеров и элементы управления карантином."""
        layout.addWidget(
            label(
                "Файлы до 16 МиБ восстанавливаются по исходному пути. Резерв сектора выгружается в IMG. Для рабочих объектов нужны права администратора Windows.",
                "dim",
                True,
            )
        )
        self.warning = label("", "amber", True)
        layout.addWidget(self.warning)
        self.resolve = button("Сверить операцию   Ctrl+R", self.resume, "primary")
        self.resolve.setShortcut("Ctrl+R")
        layout.addWidget(self.resolve)
        self.objects = table(layout, ["Файл", "Сигнатура", "Помещён"], 0)
        empty_hint(
            self.objects,
            "lock",
            "Карантин пуст",
            "Здесь появятся изолированные файлы и резервные копии.",
        )
        self.verify_button = button("Проверить целостность", self.verify_container)
        self.verify_button.setShortcut("Ctrl+T")
        self.restore_button = button("Восстановить", lambda: self.take(False), "primary")
        self.restore_button.setShortcut("Ctrl+Shift+R")
        self.remove_button = button("Удалить из карантина", lambda: self.take(True), "danger")
        row(layout, self.verify_button, self.restore_button, None, self.remove_button)
        self.objects.itemSelectionChanged.connect(self.vault_controls)

    def vault_controls(self):
        """Не предлагать действия, если в карантине не выделен объект."""
        selected = bool(self.objects.selectedIndexes())
        self.verify_button.setEnabled(selected)
        self.restore_button.setEnabled(selected and not self.locked)
        self.remove_button.setEnabled(selected and not self.locked)

    def recovery_state(self):
        """Показать незавершённое действие и не разрешать пересекающиеся изменения."""
        self.locked = True
        self.pending_job = None
        try:
            item = ledger.pending(self.store)
            self.locked = bool(item)
            if item:
                job = self.pending_job = item[0]
                title = ledger.TITLES[job["op"]]
                self.warning.setText(
                    f"Незавершённая операция · {title}\n{Path(job['meta']['path']).name[:120]}\nИзменения карантина приостановлены до сверки."
                )
        except ValueError as exc:
            self.warning.setText(str(exc))
        self.warning.setVisible(self.locked)
        self.resolve.setVisible(self.pending_job is not None)
        self.vault_controls()
        self.outstanding = self.store.con.execute("SELECT COUNT(*) FROM exports").fetchone()[0]
        self.retry.setText(f"Повторить экспорт · ожидают {self.outstanding}")
        self.retry.setVisible(bool(self.outstanding))
        for i, title, flag in ((1, "Карантин", self.locked), (2, "Отчёты", self.outstanding)):
            self.nav[i].setText("   " + title + ("   !" if flag else ""))
            self.nav[i].setShortcut("Ctrl+" + str(i + 1))

    def resume(self):
        """По подтверждению оператора и с паролем сверить одно прерванное действие."""
        job = self.pending_job
        if not job or self.job:
            return
        if not self.admin and not job["meta"].get("demo"):
            self.message("Для сверки рабочего карантина нужны права администратора Windows.")
            return
        prompt = (
            "Завершить ранее подтверждённое удаление? Если контейнер остался, он будет перезаписан и удалён безвозвратно."
            if job["op"] == "erase"
            else "Проверить контейнер и обновить записи карантина и отчёта? Существующие файлы останутся на месте."
        )
        if not self.message(prompt + "\n\n" + job["meta"]["path"], True):
            return
        password = self.password()
        if not password:
            return

        def done(note):
            """Показать результат сверки и сбросить выделение таблицы."""
            self.changed(None)
            self.message(note)

        self.setWindowTitle("Сверка карантина…")
        self.launch(lambda task: vault.reconcile(self.store, password, job), done)

    def retry_reports(self, *, automatic=False):
        """Повторить отложенный экспорт только на основе сохранённых отчётов."""
        if self.job:
            if self.exporting:
                self.job.stop.set()
                self.retry.setText("Остановка после текущего отчёта…")
                self.retry.setEnabled(False)
            return
        self.exporting = True
        self.retry.setText(f"Остановить после текущего отчёта · заданий {self.outstanding}")
        self.setWindowTitle("Восстановление отчётов…")

        def task(job):
            """Проверять запрос остановки между отчётами."""
            return self.store.retry_exports(job.stop.is_set, job.exported.emit)

        def done(count):
            """Уточнить число оставшихся заданий после повторной попытки."""
            if self.report:
                self.display(self.report, self.hit_offset)
            self.show_history(self.history_index)
            if not automatic:
                self.message(
                    f"Осталось отчётов для экспорта — {count}."
                    if count
                    else "Файлы отчётов обновлены."
                )
            elif not count:
                self.history_note.setText("Выгрузка завершена. Отчёты HTML и JSON восстановлены.")

        self.launch(task, done)
        self.pages.widget(2).setEnabled(True)
        for control in (self.reports, self.history_nav, self.open_saved, self.report_folder):
            control.setEnabled(False)

    def export_progress(self, processed):
        """Отражать число попыток без обращения к занятому соединению SQLite."""
        if self.exporting and not self.job.stop.is_set():
            self.retry.setText(
                f"Остановить после текущего отчёта · обработано {processed} из {self.outstanding}"
            )

    def history(self, layout):
        """Создать таблицу сохранённых сеансов и кнопки просмотра."""
        self.exporting = False
        self.retry = button("", self.retry_reports)
        layout.addWidget(self.retry)
        self.history_note = label("", "dim", True)
        layout.addWidget(self.history_note)
        self.history_index = 0
        self.ids = []
        self.history_range = label("", "dim")
        self.history_number = QSpinBox()
        self.history_number.setAccessibleName("Номер страницы отчётов")
        self.history_number.setMinimum(1)
        self.history_number.setKeyboardTracking(False)
        self.history_number.valueChanged.connect(lambda n: self.show_history(n - 1))
        self.newer = button("Новее", lambda: self.show_history(self.history_index - 1))
        self.older = button("Старее", lambda: self.show_history(self.history_index + 1))
        self.newer.setShortcut("Alt+Left")
        self.older.setShortcut("Alt+Right")
        self.history_nav = QWidget()
        bar = QHBoxLayout(self.history_nav)
        bar.setContentsMargins(0, 0, 0, 0)
        bar.addWidget(self.history_range)
        bar.addStretch()
        bar.addWidget(self.newer)
        bar.addWidget(self.history_number)
        bar.addWidget(self.older)
        layout.addWidget(self.history_nav)
        self.reports = table(
            layout, ["Время", "Режим", "Проверено", "Найдено", "Пропуски", "Статус"], 0
        )
        empty_hint(
            self.reports,
            "report",
            "Отчётов пока нет",
            "После первой проверки здесь появится её результат.",
        )
        self.reports.cellDoubleClicked.connect(self.open_report)
        self.open_saved = button("Открыть результаты", self.open_report, "primary")
        self.report_folder = button("Папка отчётов", self.show_folder)
        row(
            layout,
            self.open_saved,
            None,
            self.report_folder,
        )

    def show_history(self, page):
        """Запросить одну страницу, сохраняя порядок и связь строки с её сеансом."""
        if self.job:
            return
        page, total, sessions, pending = self.store.history_page(page, HISTORY_PAGE)
        self.history_index = page
        self.ids = [entry[0] for entry in sessions]
        rows = []
        totals = self.store.review_totals(HISTORY_PAGE, page * HISTORY_PAGE)
        for entry in sessions:
            state = "Ограничения" if entry[5] else "Готово"
            if entry[0] in totals:
                state = f"На проверку · {totals[entry[0]]}"
            if entry[6]:
                state = "Прервано"
            if entry[0] in pending:
                state = "Прервано · экспорт" if entry[6] else "Ждёт экспорта"
            rows.append((*entry[1:6], state))
        fill(self.reports, rows)
        self.reports.scrollToTop()
        self.open_saved.setEnabled(bool(rows))
        self.history_note.setText(
            "Ожидающие отчёты доступны в базе. До завершения выгрузки файлы могут различаться."
            if self.outstanding
            else "В отчётах HTML и JSON есть локальные пути и имя компьютера."
        )
        start = page * HISTORY_PAGE
        self.history_range.setText(
            f"Сеансы {start + 1}–{start + len(rows)} из {total}" if rows else "Проверок пока нет"
        )
        self.history_nav.setVisible(total > HISTORY_PAGE)
        self.newer.setEnabled(page > 0)
        self.older.setEnabled(start + len(rows) < total)
        self.history_number.blockSignals(True)
        self.history_number.setMaximum(max(1, (total + HISTORY_PAGE - 1) // HISTORY_PAGE))
        self.history_number.setValue(page + 1)
        self.history_number.blockSignals(False)

    def journal(self, layout):
        """Подготовить страницу событий и состояния цепочки журнала."""
        self.chain = label("", "dim")
        layout.addWidget(self.chain)
        self.logs = table(layout, ["Время", "Пользователь", "Событие", "Результат"], 2)
        row(layout, button("Проверить цепочку", lambda: self.goto(3)), None)

    def settings(self, layout):
        """Разместить настройки базы, анализа и исключений."""
        c = card(layout)
        self.base_info = label(self.base_summary(), "dim", True)
        update = button("Обновить из файла…", self.update_db)
        update.setShortcut("Ctrl+U")
        update.setToolTip("Выбрать подписанный пакет · Ctrl+U")
        row(c, tile("disk"), label("База сигнатур", "heading"), None, update)
        c.addWidget(self.base_info)
        c.addWidget(label("YARA до 1 ГиБ. ZIP, 7z, RAR до 64 МиБ · до 5 уровней.", "dim", True))
        self.cloud_status = ""
        self.ai_status = label(self.ai.mode + "  ·  Без сети", "dim", True)
        divider(c)
        row(
            c,
            tile("scan"),
            label("Анализ обнаружений", "heading"),
            None,
            button("Настроить…", self.ai_settings),
        )
        c.addWidget(self.ai_status)
        e = card(layout)
        row(e, tile("files"), label("Исключения на этот сеанс", "heading"), None)
        e.addWidget(
            label(
                "Укажите по одному локальному пути или SHA-256 в строке. Изменения требуют пароля администратора приложения.",
                "dim",
                True,
            )
        )
        self.exceptions = QPlainTextEdit()
        self.exceptions.setPlaceholderText("Путь или 64 шестнадцатеричных символа")
        self.exceptions.setMaximumHeight(105)
        e.addWidget(self.exceptions)
        self.applied = label("Нет исключений", "dim")
        row(e, self.applied, None, button("Применить", self.configure, "primary"))
        layout.addStretch()

    def system_mode(self, mode):
        """Подготовить набор целей для выбранной системной проверки."""
        if self.job:
            return
        self.choose([mode], mode)
        if self.blocked:
            return
        self.pick_title.setText(mode + " проверка" if mode != system.BOOT else mode)
        self.info.setText(
            {
                system.QUICK: "Процессы, автозапуск, временные и системные папки, MBR/VBR.",
                system.FULL: "Все локальные и съёмные диски. Проверка может занять длительное время.",
                system.BOOT: "Только чтение MBR и доступных загрузочных записей. Нужны права администратора.",
            }[mode]
        )
        self.start.setFocus()

    def update_db(self):
        """Запросить пакет обновления и заменить базу после успешной проверки."""
        chosen = QFileDialog.getOpenFileName(
            self, "Подписанный пакет обновления", "", "Базы (*.vdb)"
        )[0]
        if not chosen:
            return
        previous = self.db.revision
        try:
            local(Path(chosen))
            self.db = self.db.update(Path(chosen), self.store.root / "active.vdb")
        except OSError:
            self.store.try_log("Ошибка чтения или записи пакета баз")
            self.message(
                "База не изменена. Проверьте доступ к файлу, права записи и свободное место."
            )
            return
        except Exception:
            self.store.try_log("Пакет баз отклонён")
            self.message("Пакет повреждён, устарел или подписан другим ключом. База не изменена.")
            return
        self.blocked = False
        self.signature_label.setText("Подпись проверена")
        self.signature_icon.setPixmap(icon("check", "#80c4fc").pixmap(15, 15))
        self.base_info.setText(self.base_summary())
        self.nav_base.setText("  База  ·  " + self.db.version)
        self.nav_date.setText("  " + self.db.created + "    ·    v" + VERSION)
        status = "Подпись проверена. " + (
            "Установлен пакет той же ревизии."
            if previous == self.db.revision
            else "База обновлена."
        )
        if not self.store.try_log("Обновление базы · " + str(self.db.revision), True):
            status += " Не удалось записать событие в журнал."
        self.notice.setText(status)
        self.message(status)

    def base_summary(self):
        """Сформировать сводку версии и состава базы."""
        if self.blocked:
            return "Установленная база не прошла проверку. Сканирование заблокировано. Выберите «Обновить из файла…»."
        return f"{self.db.version}   ·   {self.db.created}   ·   SHA-256 — {len(self.db.hashes)}   ·   YARA — {self.db.count}\nЗагрузочные записи   ·   правил {getattr(self.db, 'sector_count', 0)}   ·   эталонов Windows {len(self.db.refs)}"

    def ai_settings(self):
        """Настроить анализ и проверить ключ отдельно от генерации карточек."""
        if self.job:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Анализ обнаружений на этот сеанс")
        dialog.setMinimumWidth(530)
        layout = QVBoxLayout(dialog)
        mode = QComboBox()
        mode.addItems([ai.BUILTIN, ai.CLOUD, ai.OFF])
        mode.setCurrentText(self.ai.mode)
        layout.addWidget(mode)
        note = label("", "dim", True)
        layout.addWidget(note)
        key = QLineEdit()
        key.setEchoMode(QLineEdit.Password)
        key.setMaxLength(4097)
        key.setPlaceholderText(
            "Новый ключ для замены" if self.ai.key else "Ключ авторизации GigaChat, физическое лицо"
        )
        layout.addWidget(key)
        status = label("", "dim", True)
        layout.addWidget(status)
        checked = ""
        models = ()
        title = label("Модель для анализа")
        model = QComboBox()
        model.setObjectName("cloudModel")
        model.setAccessibleName("Модель для анализа")
        apply_button = button("Применить", dialog.accept, "primary")

        def refresh():
            """Показать доступные действия для выбранного режима."""
            cloud = mode.currentText() == ai.CLOUD
            for widget in (key, status, probe):
                widget.setVisible(cloud)
            for widget in (title, model):
                widget.setVisible(cloud and bool(models))
            note.setText(
                {
                    ai.OFF: "Локальные правила без сетевых обращений.",
                    ai.BUILTIN: "Вердикт-НС работает на этом компьютере. F4 открывает карточку, F3 повторяет анализ.",
                    ai.CLOUD: "Проверьте подключение и выберите модель. По F3 вы увидите состав запроса до отправки. Ключ действует до выхода.",
                }[mode.currentText()]
            )
            probe.setEnabled(bool(key.text().strip() or self.ai.key))
            apply_button.setEnabled(not cloud or bool(models))
            if dialog.isVisible():
                dialog.adjustSize()

        def set_models(names, preferred=""):
            """Заполнить список идентификаторами для проверенного ключа."""
            nonlocal models
            models = names
            model.clear()
            model.addItems(names)
            if preferred in names:
                model.setCurrentText(preferred)
            refresh()

        def reset_key():
            """При редактировании ключа исключить применение списка другого проекта."""
            nonlocal checked
            checked = ""
            if key.text().strip():
                status.setText("Введён новый ключ. Нажмите «Проверить подключение».")
                set_models(())
            elif self.ai.key:
                status.setText(
                    "Ключ установлен на этот сеанс. Оставьте поле пустым, чтобы сохранить его. "
                    + self.cloud_status
                )
                set_models(self.ai.models)
            else:
                status.setText("Введите ключ авторизации и нажмите «Проверить подключение».")
                set_models(())

        def selected_key():
            """Сохранить текущий ключ при пустом поле или защитить новый."""
            raw = key.text().strip()
            if not raw and not self.ai.key:
                raise ValueError("Введите ключ авторизации GigaChat.")
            return ai.protect(raw) if raw else self.ai.key

        def check():
            """Запросить авторизацию и список моделей в отдельном потоке."""
            nonlocal checked
            try:
                protected = selected_key()
            except ValueError as exc:
                status.setText(str(exc))
                return
            except Exception:
                status.setText("Не удалось защитить ключ средствами Windows.")
                return
            if not self.message(
                "Проверить авторизацию и получить список моделей GigaChat? Данные файлов не отправляются. Генерация не запускается.",
                True,
            ):
                return
            status.setText("Проверяем доступ к GigaChat…")
            job = Job(lambda _: ai.check_connection(protected, self.store.log))
            loop = QEventLoop(dialog)
            job.finished.connect(loop.quit)
            dialog.setEnabled(False)
            try:
                job.start()
                loop.exec()
                job.wait()
            finally:
                dialog.setEnabled(True)
            names, checked = job.value or ((), "Не удалось завершить проверку подключения.")
            set_models(names, model.currentText())
            status.setText(checked)
            dialog.adjustSize()
            if not key.text().strip():
                self.cloud_status = checked
                self.ai_status.setText(ai.CLOUD + " · " + checked)
            self.store.log("Проверка подключения · " + checked, bool(names))

        probe = button("Проверить подключение", check)
        layout.addWidget(probe)
        mode.currentIndexChanged.connect(refresh)
        layout.addWidget(title)
        layout.addWidget(model)
        key.textChanged.connect(reset_key)
        reset_key()
        layout.addWidget(
            label(
                "Для применения настроек потребуется пароль администратора приложения.", "dim", True
            )
        )
        row(
            layout,
            None,
            button("Отмена", dialog.reject),
            apply_button,
        )
        try:
            if not dialog.exec():
                return
            selected = mode.currentText()
            choice = model.currentText()
            if selected == ai.CLOUD and choice not in models:
                self.message("Сначала проверьте подключение и выберите модель.")
                return
            try:
                secret = selected_key() if selected == ai.CLOUD else b""
            except ValueError as exc:
                self.message(str(exc))
                return
            pw = self.password()
            if not pw:
                return
            self.store.authenticate(pw, create=True)
            active = (choice,) + tuple(m for m in models if m != choice) if secret else ()
            self.store.log("Настройки анализа · " + selected + (" · " + choice if secret else ""))
            self.cloud_status = (
                (
                    checked
                    or (self.cloud_status if secret == self.ai.key else "")
                    or "Подключение не проверено."
                )
                if secret
                else ""
            )
            self.ai = ai.Settings(selected, secret, active)
            self.network.setText("  " + selected)
            self.ai_status.setText(
                selected
                + (
                    " · " + choice + " · Ключ установлен. " + self.cloud_status
                    if secret
                    else " · Без сети"
                )
            )
        except Exception:
            self.message(
                "Не удалось применить настройки. Проверьте пароль приложения и доступ к хранилищу."
            )
        finally:
            key.clear()
            dialog.deleteLater()

    def advice(self):
        """Получить рекомендацию для выбранной строки после необходимого подтверждения."""
        hit = self.selected()
        if not hit or self.job:
            return
        data = None
        if self.ai.mode == ai.CLOUD:
            try:
                if (
                    not ai.boot_hit(hit)
                    and not self.db.hashes.get(hit["digest"]) == hit["name"]
                    and hit["name"] not in {r.identifier for r in self.db.rules}
                    and hit["name"] not in ("Test.Hash.01", "Test_Verdict_Marker")
                ):
                    raise ValueError
                data = ai.cloud_object(
                    hit, (hit.get("signature_status", ""), hit.get("publisher", ""))
                )
            except Exception:
                self.message("Не удалось подтвердить сигнатуру.")
                return
            if not self.message(ai.consent_text(self.ai.model_id, data), True):
                return
        self.start.setEnabled(False)
        self.state.setText("Анализ…")

        def done(outcome):
            """Сохранить проверенный вывод в карточке и отчёте сеанса."""
            answer, hit["signature_status"], hit["publisher"] = outcome
            hit["baseline"] = hit.get("baseline") or hit["note"]
            hit["analysis"] = answer
            hit["note"] = answer["description"]
            hit["advice"] = ai.recommendation(hit, answer)
            self.store.save(self.report)
            info = "Рекомендация · " + ai.summary(answer) + " · " + answer["severity"]
            if answer.get("priority_rule"):
                info += " · повышен приоритет"
            if answer.get("fallback_reason"):
                info += " · " + answer["fallback_reason"]
            if settings.mode == ai.CLOUD:
                self.cloud_status = (
                    answer.get("fallback_reason") or "Ответ GigaChat получен и проверен."
                )
                self.ai_status.setText(
                    ai.CLOUD + " · " + settings.model_id + " · " + self.cloud_status
                )
            if settings.mode == ai.CLOUD:
                self.store.log(info, status="Резерв" if answer.get("fallback") else "Ответ принят")
            else:
                self.store.log(info)
            self.state.setText("Результаты")
            self.details()

        settings = self.ai
        catalog = self.db
        demo_session = self.report["mode"] == "Учебный пример"
        self.launch(
            lambda job: ai.reassess(
                hit,
                settings,
                self.store.log,
                catalog=catalog,
                demo_session=demo_session,
                confirmed=data,
            ),
            done,
        )

    def reserve_records(self):
        """Запросить подтверждение и создать зашифрованные резервные копии записей."""
        if self.locked or not self.records or not self.admin or self.job:
            return
        if not self.message(
            "Сохранить прочитанные секторы в зашифрованном карантине? Следующая проверка сравнит их с этой копией. Сверьте номер диска и разметку. Изменения не всегда означают заражение.",
            True,
        ):
            return
        password = self.password()
        if not password:
            return
        self.state.setText("Резервирование…")
        self.start.setEnabled(False)

        def done(_):
            """Уведомить оператора о завершении резервирования."""
            self.records = {}
            self.changed(None)
            self.message("Резерв сохранён в карантине. Восстановление создаёт отдельный файл IMG.")

        self.launch(
            lambda job: vault.reserve(self.store, self.report, self.records, password), done
        )

    def image_copy(self):
        """Создать резерв и новую копию образа MBR по выбранному эталону."""
        if self.records and self.mode == system.BOOT:
            self.reserve_records()
            return
        if not self.report or self.mode != "Образ сектора":
            return
        if self.job or self.locked or not self.report.get("image_digest"):
            return
        if not self.admin:
            self.message("Для зашифрованного резерва образа нужны права администратора Windows.")
            return
        src = self.targets[0]
        reference = QFileDialog.getOpenFileName(
            self, "Выберите доверенный образ MBR для замены кода", "", "Образы (*.img *.bin)"
        )[0]
        if not reference or not self.message(
            "Сохранить оригинал в зашифрованном карантине и создать новый IMG в отчётах? "
            "Проверьте происхождение эталона. Исходный образ и физический диск не изменятся.",
            True,
        ):
            return
        password = self.password()
        if not password:
            return

        def done(pair):
            """Показать имя восстановленного файла после проверки зашифрованного резерва."""
            self.state.setText("Копия MBR создана")
            self.message("Резерв проверен и сохранён в карантине. В отчётах создан " + pair[1].name)

        self.state.setText("Проверка резервной копии…")
        self.start.setEnabled(False)
        self.launch(
            lambda job: system.rebuild_image(
                src, Path(reference), self.store, self.report, password
            ),
            done,
        )

    def goto(self, index):
        """Перейти на страницу и обновить связанные с ней данные."""
        if self.job:
            return
        for i, obj in enumerate(self.nav):
            obj.setChecked(i == index)
        self.pages.setCurrentIndex(index)
        if index == 1:
            self.containers = vault.entries(self.store)
            fill(
                self.objects,
                [(x["path"], x["name"], x["time"]) for x in self.containers],
            )
        if index == 2:
            self.show_history(0)
        if index == 3:
            self.chain.setText(
                "Цепочка SHA-256 проверена. Последние 500 событий."
                if self.store.valid()
                else "Целостность журнала нарушена!"
            )
            fill(self.logs, self.store.recent())

    def message(self, text, question=False):
        """Показать уведомление или запросить явное согласие на операцию."""
        box = QMessageBox(self)
        box.setWindowTitle("Вердикт-СВМ")
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        if question:
            yes = box.addButton("Продолжить", QMessageBox.AcceptRole)
            no = box.addButton("Отмена", QMessageBox.RejectRole)
            box.setDefaultButton(no)
            box.exec()
            return box.clickedButton() == yes
        box.addButton("Закрыть", QMessageBox.AcceptRole)
        box.exec()

    def password(self):
        """Запросить пароль и подтверждение при первом назначении."""
        first = not self.store.configured

        def ask(title):
            """Получить скрытый ввод в диалоге с заданным заголовком."""
            dialog = QInputDialog(self)
            dialog.setWindowTitle("Администратор приложения")
            dialog.setLabelText(title)
            dialog.setTextEchoMode(QLineEdit.Password)
            dialog.setOkButtonText("Продолжить")
            dialog.setCancelButtonText("Отмена")
            if dialog.exec():
                return dialog.textValue()

        value = ask(
            "Создайте пароль из 12–128 символов. Сохраните его для восстановления."
            if first
            else "Введите пароль администратора приложения."
        )
        if value and first and ask("Повторите пароль.") != value:
            self.message("Пароли не совпадают.")
            return None
        return value

    def configure(self):
        """Применить проверенные исключения по пути и хешу."""
        paths = []
        hashes = []
        try:
            for line in self.exceptions.toPlainText().splitlines():
                line = line.strip()
                if re.fullmatch("[a-fA-F0-9]{64}", line):
                    hashes.append(line.lower())
                elif line:
                    path = Path(line)
                    local(path)
                    paths.append(path)
            pw = self.password()
            if pw:
                self.store.authenticate(pw, create=True)
                self.paths, self.hashes = paths, hashes
                self.store.log("Изменены исключения на сеанс")
                self.applied.setText(f"Путей — {len(paths)}  ·  Хешей — {len(hashes)}")
        except (ValueError, OSError) as exc:
            self.message(str(exc) if isinstance(exc, ValueError) else "Не удалось прочитать путь.")

    def choose(self, targets, mode="Выборочная"):
        """Подготовить выбранные цели и вывести актуальность базы до запуска."""
        if self.blocked:
            self.message(BLOCKED)
            return
        if not targets:
            return
        self.records = {}
        self.notice.setText(
            f"База · {self.db.version} · {self.db.created}"
            + (" · Обновите базу." if self.db.age > 3 else "")
        )
        self.mode = mode
        for opt, item in zip(self.modes, (system.QUICK, system.FULL, system.BOOT), strict=True):
            opt.setChecked(mode == item)
        if self.output.isVisible():
            self.show_output(False)
        self.targets = list(map(Path, targets))
        self.pick_title.setText(mode + " проверка" if mode == "Выборочная" else mode)
        self.info.setText(
            self.info.fontMetrics().elidedText(
                str(self.targets[0]), Qt.ElideMiddle, max(180, self.chooser.width() // 2 - 84)
            )
            + (f"   +{len(targets) - 1}" if len(targets) > 1 else "")
        )
        self.start.setText("Начать проверку")
        self.start.setEnabled(True)
        self.start.setFocus()
        self.report = None
        self.pager.hide()
        self.results.setRowCount(0)
        self.empty.show()
        self.empty_title.setText("Объекты выбраны")
        self.empty_sub.setText("Нажмите «Начать проверку».")
        self.state.setText("Готово к проверке")
        self.stats.clear()
        self.bar.setValue(0)
        self.selection()

    def pick_files(self):
        """Выбрать один или несколько файлов для проверки."""
        self.choose(QFileDialog.getOpenFileNames(self, "Выберите файлы")[0])

    def pick_dir(self):
        """Выбрать каталог для рекурсивной проверки."""
        path = QFileDialog.getExistingDirectory(self, "Выберите папку")
        if path:
            self.choose([path])

    def pick_boot(self):
        """Выбрать образ загрузочной записи и перейти к его проверке."""
        path = QFileDialog.getOpenFileName(self, "Образ 512 байт", "", "Образы (*.bin *.img)")[0]
        if path:
            self.choose([path], "Образ сектора")

    def demo_run(self):
        """Создать учебные данные и запустить проверку отдельным набором правил."""
        if self.blocked:
            self.message(BLOCKED)
            return
        try:
            self.choose([examples(self.store.lab)], "Учебный пример")
            self.begin()
        except OSError:
            self.message("Не удалось создать примеры. Убедитесь, что папка доступна для записи.")

    def busy(self, flag):
        """Ограничить недоступные действия на время фоновой операции."""
        for widget in [*self.nav, *self.modes, self.files, self.folder, self.boot, self.demo]:
            widget.setEnabled(not flag)
        self.back.setEnabled(not flag and not self.unsaved)
        self.all_reports.setEnabled(not flag)
        self.pages.widget(1).setEnabled(not flag)
        self.pages.widget(2).setEnabled(not flag)
        self.bar.setRange(0, 0 if flag else 100)
        self.selection()

    def launch(self, task, done):
        """Назначить обработчик результата и запустить фоновое задание."""
        self.job = Job(task)
        self.done = done
        self.busy(True)
        self.job.progress.connect(self.progress)
        self.job.first_hit.connect(self.preview)
        self.job.exported.connect(self.export_progress)
        self.job.finished.connect(self.finished_job)
        self.job.start()

    def finished_job(self):
        """Вернуть управление окну и обработать результат завершённого задания."""
        job = self.job
        self.job = None
        if self.exporting:
            self.exporting = False
            for control in (
                self.retry,
                self.reports,
                self.history_nav,
                self.open_saved,
                self.report_folder,
            ):
                control.setEnabled(True)
        if self.timing and job.error:
            self.results.setRowCount(0)
            self.empty.show()
            self.empty_title.setText("Проверка прервана")
            self.empty_sub.setText("Предварительные данные не сохранены.")
        self.pulse.stop()
        self.timing = None
        self.recovery_state()
        self.busy(False)
        self.start.setText("Повторить проверку" if self.report else "Начать проверку")
        self.start.setEnabled(bool(self.targets))
        self.setWindowTitle("Вердикт-СВМ  ·  Учебная версия")
        if job.error:
            self.store.try_log(job.error)
            self.state.setText("Операция прервана")
            if self.locked:
                self.goto(1)
            self.message(job.error)
        else:
            try:
                self.done(job.value)
            finally:
                if not self.job:
                    self.recovery_state()
        job.deleteLater()

    def progress(self, checked, skipped, found, path):
        """Обновить путь и счётчики независимо от показаний таймера."""
        self.counters(checked, skipped, found)
        self.info.setText(self.info.fontMetrics().elidedText(path, Qt.ElideMiddle, 560))

    def counters(self, checked, skipped, found):
        """Запоминать последнюю сводку, чтобы старый снимок не откатывал счётчики."""
        self.counts = (checked, skipped, found)
        self.stats.setText(
            f"Проверено {checked}   ·   Совпадений {found}   ·   Пропусков {skipped}"
        )

    def preview(self):
        """Показать новые совпадения без доступа к изменяемому отчёту рабочего потока."""
        if not self.job or not self.timing or self.report:
            return
        batch = self.job.live.take()
        if batch is None:
            return
        counts, rows = batch
        self.counters(*(max(a, b) for a, b in zip(counts, self.counts, strict=True)))
        self.empty.hide()
        self.results.setUpdatesEnabled(False)
        try:
            fill(self.results, rows)
            self.results.scrollToTop()
        finally:
            self.results.setUpdatesEnabled(True)
        if not self.job.stop.is_set():
            self.state.setText(
                "Последние 50 совпадений"
                if counts[2] > PREVIEW_LIMIT
                else "Предварительные совпадения"
            )

    def refresh_elapsed(self):
        """Показывать состояние ожидания, пока файловая операция не вернула управление."""
        if self.job and self.timing:
            self.preview()
            text = self.timing.tick()
            if self.job.stop.is_set():
                self.state.setText("Остановка…")
                self.notice.setText("Ожидание текущей операции. Затем сохранится частичный отчёт.")
            elif text:
                if self.job.analyzing:
                    self.state.setText("Анализ совпадений…")
                    text = text.split("   ·   ")[0] + "   ·   Подготовка карточек и рекомендаций."
                self.notice.setText(text)

    def begin(self):
        """Начать проверку после контроля прав и возраста базы либо запросить остановку."""
        if self.job:
            self.job.stop.set()
            self.start.setEnabled(False)
            self.refresh_elapsed()
            return
        if self.unsaved:
            self.persist_results()
            return
        if self.blocked:
            self.message(BLOCKED)
            return
        if not self.targets:
            return
        if self.db.age > 30 and not self.message("База старше 30 дней. Продолжить проверку?", True):
            return
        system_scan = self.mode in (system.QUICK, system.FULL, system.BOOT)
        if system_scan and not self.admin:
            if self.mode == system.BOOT:
                self.message(
                    "Для чтения физических устройств откройте приложение от имени администратора Windows."
                )
                return
            if not self.message(
                "Проверка будет ограничена. Каталоги Windows и физические секторы будут пропущены. Продолжить?",
                True,
            ):
                return
        if self.mode == system.FULL and not self.message(
            "Прочитать все доступные локальные и съёмные диски? Файлы останутся без изменений.",
            True,
        ):
            return
        try:
            require_space(self.store.root)
            self.store.log("Начата проверка · " + self.mode)
        except (ValueError, sqlite3.Error, OSError) as exc:
            self.message(str(exc) if isinstance(exc, ValueError) else WRITE_ERROR)
            return
        self.show_output(True)
        self.empty.show()
        self.start.setText("Остановить")
        self.report = None
        self.pager.hide()
        self.results.setRowCount(0)
        self.records = {}
        self.notice.setText(
            "Совпадения появятся здесь. Действия станут доступны после записи отчёта."
        )
        self.counts = (0, 0, 0)
        self.empty_title.setText("Идёт проверка")
        self.empty_sub.setText("Сканер читает файлы без запуска.")
        self.state.setText("Проверка…")
        self.stats.clear()
        start = stamp()
        self.timing = timing = metrics.ScanTiming()

        base = demo_catalog() if self.mode == "Учебный пример" else self.db

        records = {}
        settings = self.ai
        demo = self.mode == "Учебный пример"

        def task(job):
            """Выполнить проверку заданного режима и собрать измерения процесса."""

            def notify(*args):
                """Отметить прогресс в рабочем потоке и передать его окну."""
                timing.progress()
                job.progress.emit(*args)

            def publish(checked, skipped, found, finding):
                """Первую строку показать сразу. Последующие обновления забирает таймер окна."""
                job.live.append(checked, skipped, found, finding)
                if found == 1:
                    job.first_hit.emit()

            timing.begin()
            root = (
                Path(sys.executable).parent
                if getattr(sys, "frozen", False)
                else Path("assets").absolute()
            )
            excluded = {
                root / name
                for name in (
                    "Verdict.exe",
                    "rules.yar",
                    "signatures.sqlite",
                    "Update.vdb",
                    "Notices.txt",
                )
            }
            if getattr(sys, "frozen", False):
                excluded.add(Path(sys._MEIPASS))
            if system_scan:
                excluded.add(self.store.root)
            scanner = Scanner(
                base,
                job.stop.is_set,
                notify,
                [
                    *self.paths,
                    self.store.vault,
                    self.store.demo_vault,
                    self.store.reports,
                    self.store.root / "events.sqlite",
                ],
                self.hashes,
                restrict_system=not self.admin,
                internal=excluded,
            )
            scanner.result.publish = publish
            with metrics.observe_memory(scanner.guard):
                if system_scan:
                    if self.admin and self.mode in (system.QUICK, system.BOOT):
                        scanner.baselines = vault.baselines(self.store)
                    result = system.run_system(scanner, self.mode, self.admin)
                    if self.mode == system.BOOT and not result.stopped:
                        records.update(scanner.records)
                    if not self.admin:
                        result.details.insert(
                            0, "Сокращённая проверка без прав администратора Windows."
                        )
                else:
                    result = scanner.run(
                        self.targets,
                        self.mode == "Образ сектора",
                        trace_files=self.mode == "Выборочная",
                    )
                del scanner.result.publish
                if result.hits:
                    job.analyzing = True
                    notify(
                        result.checked, result.skipped, len(result.hits), str(result.hits[-1].path)
                    )
                ai.automatic(result, settings, base, demo, job.stop.is_set)
            timing.finish(result)
            metrics.finish(result, self.startup_seconds)
            return self.store.prepare(base, self.mode, self.targets, start, result)

        def done(report):
            """Сохранить результаты проверки и обновить таблицу обнаружений."""
            self.records = records
            self.unsaved = report
            self.persist_results()

        self.pulse.start()
        self.launch(task, done)

    def persist_results(self):
        """Сохранить тот же сеанс после отказа базы, не повторяя сканирование."""
        report = self.unsaved
        self.start.setEnabled(False)
        self.start.setText("Сохранение…")
        self.state.setText("Запись отчёта…")
        self.notice.setText("Сохраняются результаты и журнал. Дождитесь окончания записи.")

        def save(task):
            """Выполнить транзакцию и экспорт вне потока интерфейса."""
            try:
                self.store.commit_report(report)
            except (sqlite3.Error, OSError):
                return False
            return True

        self.launch(save, self.saved)

    def saved(self, success):
        """Разрешить повтор той же записи или показать сохранённый результат."""
        report = self.unsaved
        if not success:
            for widget in [*self.nav, *self.modes, self.files, self.folder, self.boot, self.demo]:
                widget.setEnabled(False)
            self.start.setText("Повторить запись")
            self.start.setEnabled(True)
            self.start.setFocus()
            self.state.setText("Отчёт ещё не записан")
            self.stats.setText(
                f"Проверено {report['result']['checked']}   ·   Совпадений {len(report['result']['hits'])}"
            )
            self.empty_title.setText("Результат только в памяти")
            self.empty_sub.setText("Освободите место и нажмите «Повторить запись».")
            self.notice.setText(WRITE_ERROR)
            self.message(WRITE_ERROR + " Не закрывайте программу до повторной записи.")
            return
        self.unsaved = None
        self.busy(False)
        self.start.setText("Начать проверку")
        self.display(report)

    def display(self, report, offset=0):
        """Показать текущий или ранее сохранённый отчёт в главном окне."""
        self.report = report
        self.start.setText("Повторить проверку")
        self.show_output(True)
        r = report["result"]
        self.empty.setVisible(not r["hits"])
        self.empty_title.setText(
            "Совпадений нет" if r["checked"] else "Нет полностью проверенных объектов"
        )
        self.empty_sub.setText("Отсутствие совпадений не гарантирует безопасность.")
        if r["skipped"]:
            self.empty_sub.setText(
                "Откройте «Ограничения», чтобы увидеть пропуски и неполные проверки."
            )
        if r.get("info_count") and not r["skipped"]:
            self.empty_sub.setText(
                f"F5 → «Справочно» · записей {r['info_count']}. Подробности проверки сохранены."
            )
        if r.get("review_count"):
            self.empty_title.setText(f"Требуют внимания · {r['review_count']}")
            self.empty_sub.setText(
                "F5 → «На проверку». Сигнатурных совпадений нет. Проверьте происхождение файлов."
            )
        if r["stopped"]:
            self.empty_title.setText("Проверка остановлена")
            self.empty_sub.setText("В отчёте только обработанные объекты.")
        self.bar.setValue(0 if r["stopped"] else 100)
        self.state.setText(metrics.outcome(r))
        self.progress(r["checked"], r["skipped"], len(r["hits"]), report["targets"][0])
        if r.get("review_count"):
            self.stats.setText(self.stats.text() + f"   ·   На проверку {r['review_count']}")
        if self.mode in (system.QUICK, system.FULL, system.BOOT):
            amount = (
                f"записей {len(r.get('sectors', {}))}"
                if self.mode == system.BOOT
                else f"{r.get('processed_bytes', 0) / 1048576:.1f} МиБ"
            )
            target = f"{self.mode}   ·   {amount}"
        else:
            target = self.info.fontMetrics().elidedText(report["targets"][0], Qt.ElideMiddle, 420)
        self.info.setText(f"{target}   ·   {metrics.elapsed_text(r.get('elapsed', 0))}")
        self.show_hits(offset)
        if self.store.con.execute("SELECT 1 FROM exports WHERE id=?", (report["id"],)).fetchone():
            self.notice.setText("Результат сохранён в базе. Повторите экспорт в разделе «Отчёты».")
            return
        if r["stopped"]:
            self.notice.setText("Проверка остановлена. В отчёте только обработанные объекты.")
            return
        if r.get("review_count"):
            self.notice.setText(
                "F5 → «На проверку» · проверьте источник и назначение объектов. Вывод о заражении делать рано."
            )
            return
        if r.get("auto_analysis"):
            self.notice.setText(
                "F4 · Карточка     F3 · Анализ по запросу     F5 · Сводка и ограничения"
            )
            return
        if r.get("timing", {}).get("warning"):
            self.notice.setText("Замечена задержка или сдвиг часов. Сведения о проверке — F5.")
            return
        if r.get("slow_reads") or r.get("timing", {}).get("progress_gaps"):
            self.notice.setText(
                f"Долгих чтений — {r.get('slow_reads', 0)} · пауз в сообщениях — {r.get('timing', {}).get('progress_gaps', 0)}. Подробности — F5."
            )
            return
        self.notice.setText(
            self.info.fontMetrics().elidedText(
                " ".join(r["details"]), Qt.ElideRight, max(450, self.notice.width() - 12)
            )
            or (
                "Ограничения перечислены в отчёте. База · " + report["base"]
                if r["skipped"]
                else report["base"] + "  ·  Отчёты HTML и JSON сохранены."
            )
        )

    def show_hits(self, offset):
        """Создать ячейки только для текущей страницы полного отчёта."""
        hits = self.report["result"]["hits"]
        last = max(0, len(hits) - 1) // RESULT_PAGE * RESULT_PAGE
        self.hit_offset = start = max(0, min(offset, last))
        end = min(start + RESULT_PAGE, len(hits))
        self.pager.setVisible(len(hits) > RESULT_PAGE)
        self.earlier.setEnabled(start > 0)
        self.later.setEnabled(end < len(hits))
        self.hit_range.setText(f"Совпадения {start + 1}–{end} из {len(hits)}" if hits else "")
        fill(
            self.results, [(x["path"], x["name"], x["kind"], x["action"]) for x in hits[start:end]]
        )
        self.results.scrollToTop()
        self.selection()

    def selected(self):
        """Связать выбранную строку с её исходной записью, включая следующие страницы."""
        i = self.results.currentRow()
        if self.report and 0 <= i < self.results.rowCount():
            return self.report["result"]["hits"][self.hit_offset + i]

    def selection(self):
        """Установить доступность операций для выбранного типа объекта."""
        hit = self.selected()
        self.details_btn.setEnabled(bool(hit and not self.job))
        result = self.report["result"] if self.report else {}
        self.skips.setText("Сведения" if not result.get("errors") else "Ограничения")
        self.skips.setShortcut("F5")
        self.skips.setToolTip("Сведения о проверке и причины пропусков · F5")
        self.skips.setEnabled(bool(result and not self.job))
        self.analyze.setEnabled(
            bool(
                hit
                and (hit["kind"] in ("Файл", "Вложение") or ai.boot_hit(hit))
                and not self.job
                and hit["action"] != "В карантине"
            )
        )
        self.image_btn.setText("В резерв" if self.records else "Копия MBR")
        self.image_btn.setShortcut("F10")
        self.image_btn.setVisible(
            bool(
                self.report
                and (self.report.get("image_digest") or (self.records and not self.locked))
                and not self.job
            )
        )
        allowed = False
        if hit and hit["kind"] == "Файл" and hit["action"] in ("Без изменений", "Восстановлено"):
            try:
                location = vault.location(self.store, hit, self.db if self.admin else None)
                allowed = local(location).st_size <= LIMIT
            except (ValueError, OSError):
                allowed = False
        self.isolate.setEnabled(allowed and not self.job and not self.locked)
        self.isolate.setToolTip(
            "Для отдельного подтверждённого файла до 16 МиБ."
            if self.admin
            else "Без повышения прав доступен только учебный карантин."
        )

    def details(self, *args):
        """Открыть карточку с основанием обнаружения и рекомендацией."""
        hit = self.selected()
        if not hit:
            return
        box = QDialog(self)
        box.setWindowTitle("Карточка обнаружения")
        box.setFixedWidth(min(690, self.screen().availableGeometry().width() - 55))
        from PySide6.QtWidgets import QScrollArea

        outer = QVBoxLayout(box)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        content = QWidget()
        scroll.setWidget(content)
        outer.addWidget(scroll)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignTop)
        layout.addWidget(label(hit["name"], "heading", True))
        layout.addWidget(label(hit["path"][:350], "dim", True))
        extra = hit.get("analysis", {})
        layout.addWidget(
            label(
                " · ".join(
                    filter(
                        None,
                        [
                            hit["kind"],
                            hit["method"],
                            hit.get("source", "База"),
                            hit.get("origin", ""),
                        ],
                    )
                ),
                "dim",
                True,
            )
        )
        if hit.get("signature_status"):
            layout.addWidget(
                label(
                    "Подпись · "
                    + hit["signature_status"]
                    + (
                        " · " + hit["publisher"]
                        if hit.get("publisher")
                        else " · издатель неизвестен"
                    ),
                    "dim",
                    True,
                )
            )
        if len(hit.get("rules", [])) > 1:
            layout.addWidget(
                label(
                    "Правил YARA · " + str(len(hit["rules"])) + ". Полный список в отчёте.",
                    "dim",
                    True,
                )
            )
        divider(layout)
        layout.addWidget(label("Основание обнаружения", "heading"))
        layout.addWidget(label(hit.get("baseline") or hit["note"], "", True))
        if extra:
            divider(layout)
            title = ai.class_label(extra) + " · " + extra["severity"] + " приоритет"
            if extra.get("mode") == ai.CLOUD:
                title = "Класс индикатора · " + title
            layout.addWidget(label(title, "heading", True))
            layout.addWidget(label(ai.summary(extra), "dim", True))
            if extra.get("mode") == ai.CLOUD:
                layout.addWidget(label("Оценка модели · требует проверки", "heading", True))
            if hit["note"] != hit.get("baseline"):
                layout.addWidget(label(hit["note"], "", True))
        else:
            layout.addWidget(label("Анализ не запускался · F3", "dim"))
        cloud = extra.get("mode") == ai.CLOUD
        if cloud:
            layout.addWidget(label("Обоснование · " + extra["reason"], "dim", True))
            if extra.get("assessment_context"):
                layout.addWidget(
                    label(
                        "Предполагаемый тип ПО · " + extra["assessment_context"]["software_type"],
                        "dim",
                        True,
                    )
                )
            assessment = ai.explanation({k: v for k, v in extra.items() if k != "review_first"})
            if assessment:
                layout.addWidget(label(assessment, "", True))
            divider(layout)
            layout.addWidget(label("Рекомендация приложения", "heading", True))
        layout.addWidget(
            label(
                ("" if cloud else "Рекомендация — ")
                + hit["advice"]
                + (" (вероятно ложное срабатывание)" if hit["advice"] == "Восстановить" else ""),
                "badge"
                if hit["advice"] == "Восстановить"
                else "red"
                if hit["advice"] == "Удалить"
                else "amber",
                True,
            )
        )
        if extra and not cloud:
            meta = "Источники · " + ", ".join(extra["sources"])
            layout.addWidget(
                label(
                    meta + "\n" + extra["reason"] + "\n" + "\n".join(extra.get("context", [])),
                    "dim",
                    True,
                )
            )
        if cloud:
            layout.addWidget(
                label("Источник индикатора · " + ", ".join(extra["sources"]), "dim", True)
            )
        explanation = extra.get("review_reason", "") if cloud else ai.explanation(extra)
        if explanation:
            if extra.get("simulation"):
                heading, _, body = explanation.partition("\n")
                divider(layout)
                layout.addWidget(label(heading, "heading", True))
                layout.addWidget(label(body, "dim", True))
            else:
                layout.addWidget(label(explanation, "dim", True))
        digest = label("SHA-256\n" + hit["digest"], "dim", True)
        digest.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(digest)
        if hit["entropy"] is not None:
            layout.addWidget(label(f"Энтропия — {hit['entropy']:.3f} бит/байт", "dim"))
        row(
            outer,
            label("Решение оператора — " + hit["action"]),
            None,
            button("Закрыть", box.accept),
        )
        box.resize(box.width(), min(710, self.screen().availableGeometry().height() - 70))
        box.exec()

    def limits(self):
        """Показать измерения проверки, сводку причин и подробности ограничений."""
        ResultsDialog(self, self.report["result"]).exec()

    def put(self):
        """Запросить подтверждение и поместить выбранный файл в карантин."""
        hit = self.selected()
        if (
            self.locked
            or not hit
            or not self.message(
                "Изолировать этот файл? После проверки контейнера оригинал будет удалён.\n\n"
                + hit["path"],
                True,
            )
        ):
            return
        pw = self.password()
        if pw:
            self.state.setText("Шифрование…")
            self.start.setEnabled(False)
            self.launch(
                lambda job: vault.isolate(self.store, self.report, hit, pw, self.db),
                self.changed,
            )

    def verify_container(self):
        """Показать подтверждённые метаданные без записи открытого файла."""
        i = self.objects.currentRow()
        if self.job or i < 0:
            return
        uid = self.containers[i]["id"]
        pw = self.password()
        if not pw:
            return

        def show(meta):
            """Показать проверенные данные контейнера без извлечения объекта."""
            self.message(
                "\n\n".join(
                    filter(
                        None,
                        [
                            "Целостность подтверждена. Имитовставка и SHA-256 совпадают.",
                            meta["name"] + " · " + meta["time"],
                            meta["path"],
                            meta["digest"],
                            meta.get("note"),
                            meta.get("advice"),
                            ai.summary(meta["analysis"]) if meta.get("analysis") else "",
                            ai.explanation(meta.get("analysis", {})),
                            "Контейнер остался в карантине. Файл не извлекался на диск.",
                        ],
                    )
                )
            )

        self.setWindowTitle("Проверка целостности…")
        self.launch(lambda job: vault.verify_entry(self.store, uid, pw), show)

    def take(self, delete):
        """Восстановить или удалить выбранный контейнер по подтверждению оператора."""
        i = self.objects.currentRow()
        if self.locked or i < 0:
            return
        if not self.admin and not self.containers[i].get("demo"):
            self.message("Для рабочего карантина нужны права администратора Windows.")
            return
        sector = self.containers[i]["kind"] == vault.SECTOR
        uid = self.containers[i]["id"]
        prompt = (
            "Безвозвратно удалить объект из карантина?"
            if delete
            else "Создать файл IMG в папке отчётов? Резерв останется в карантине. Записи на устройство не будет."
            if sector
            else "Восстановить файл в исходную папку? Небезопасный объект снова станет доступен."
        )
        if not self.message(prompt + "\n\n" + self.containers[i]["path"], True):
            return
        pw = self.password()
        if pw:
            self.setWindowTitle("Проверка контейнера…")
            self.launch(lambda job: vault.release(self.store, uid, pw, delete), self.changed)

    def changed(self, value):
        """Сохранить выбор в том же отчёте. Не подставлять соседний объект для удаления."""
        if self.report:
            index = self.results.currentRow()
            self.display(self.store.read(self.report["id"]), self.hit_offset)
            if 0 <= index < self.results.rowCount():
                self.results.selectRow(index)
        page = self.pages.currentIndex()
        self.goto(page)
        if page == 1 and not isinstance(value, Path):
            self.objects.setCurrentCell(-1, -1)
            self.objects.clearSelection()
        if isinstance(value, Path):
            self.message("В папке отчётов сохранён образ " + value.name)

    def open_report(self, *args):
        """Загрузить выбранный сеанс из локального хранилища."""
        i = self.reports.currentRow()
        if not self.job and 0 <= i < len(self.ids):
            r = self.store.read(self.ids[i])
            self.goto(0)
            self.choose(r["targets"], r["mode"])
            self.display(r)
            self.state.setText("Архив · " + metrics.outcome(r["result"]))

    def show_folder(self):
        """Открыть каталог экспортированных отчётов в проводнике Windows."""
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices

        local(self.store.reports)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.store.reports)))

    def closeEvent(self, event):
        """Разрешить завершение работы после окончания активного задания."""
        if (
            not self.job
            and self.unsaved
            and not self.message(
                "Результат проверки ещё не записан. Закрыть программу и потерять этот результат?",
                True,
            )
        ):
            event.ignore()
            return
        if self.job:
            self.job.stop.set()
            self.message("Дождитесь завершения текущей операции.")
            event.ignore()
        else:
            self.store.close()
            event.accept()
