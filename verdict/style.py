"""Визуальные компоненты интерфейса и векторные пиктограммы."""

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPalette, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

STYLE = """
QWidget { color:#f1f2f6; font:13px "Segoe UI"; background:transparent; }
QWidget#shell {
 background:qlineargradient(x1:0,y1:0,x2:0.93,y2:1,stop:0 #151a2a,stop:0.55 #101522,stop:1 #141923);
}
QFrame#sidebar, QStackedWidget#workspace {
 border:1px solid rgba(255,255,255,35); border-top-color:rgba(255,255,255,48); border-radius:17px;
}
QFrame#sidebar {background:qlineargradient(x1:0,y1:0,x2:0.65,y2:1,stop:0 #303242,stop:0.38 #272936,stop:1 #1e202b);}
QStackedWidget#workspace {background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #1e1e21,stop:1 #1c1c1f);}
QDialog, QMessageBox, QMenu {background:#1e1e22;}
QFrame#sidebar QPushButton {background:transparent; color:#e7e9f1; border:1px solid transparent; border-radius:8px;
 text-align:left; padding:7px 10px; font-weight:500; min-height:18px;}
QFrame#sidebar QPushButton:hover {background:rgba(178,208,255,21);}
QFrame#sidebar QPushButton:checked {background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #3b5873,stop:1 #354e67);
 border-top-color:#4b6580; color:white; font-weight:600;}
QFrame#sidebar QPushButton:focus {border-color:#7cbded;}
QFrame#sidebar QPushButton:disabled {color:#9ba2b0;}
QLabel#title {font-size:25px;font-weight:700;color:#fafafa;}
QLabel#brand {font-size:16px;font-weight:700;color:#fafafa;}
QLabel#heading {font-size:14px;font-weight:600;color:#f8f8fb;}
QLabel#section {font-size:14px;font-weight:600; padding-left:1px; color:#fbfbff;}
QLabel#dim {color:#bfc0cc;font-size:12px;}
QLabel#small {color:#c8cad5;font-size:12px;}
QLabel#tile {background:qlineargradient(x1:0,y1:0,x2:0.7,y2:1,stop:0 #38556c,stop:1 #2d4258);
 border:1px solid rgba(164,210,255,20); border-top-color:rgba(202,231,255,43); border-radius:8px;}
QLabel#badge {background:#223e38;color:#8ce4c1;font-weight:600;font-size:12px;padding:5px 11px;border-radius:12px;}
QLabel#amber, QLabel#red {background:#493926;color:#ffce86;font-weight:600;padding:6px 11px;border-radius:10px;}
QLabel#red {background:#482a34;color:#ffabb2;}
QFrame#card,QFrame#group,QTableWidget,QListWidget {
 background:qlineargradient(x1:0,y1:0,x2:0.18,y2:1,stop:0 rgba(51,52,61,163),stop:0.47 rgba(43,43,50,175),stop:1 rgba(39,39,45,190));
 border:1px solid #37373d;border-top-color:#404047;border-radius:12px;
}
QFrame#rule {background:rgba(255,255,255,29);border:none;max-height:1px;min-height:1px;}
QPushButton {background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #414249,stop:0.48 #38393f,stop:1 #303136);
 border:1px solid #48494f;border-top-color:#61636d;border-radius:15px; padding:6px 14px;min-height:18px;
 color:#f6f7fb;font-weight:500;}
QPushButton:hover {background:#43454f;border-color:#616571;}
QPushButton:pressed {background:#2b3038;}
QPushButton#primary {background:qlineargradient(x1:0,y1:0,x2:0.1,y2:1,stop:0 #356d9e,stop:1 #285b8f);
 border:1px solid #437eb7;border-top-color:#70a2d4;color:#ffffff;font-weight:600;}
QPushButton#primary:hover {background:#3879b7;border-color:#88c2f2;}
QPushButton#primary:pressed {background:#214d75;}
QPushButton#danger {background:#462b33;color:#ffb5bd;border:1px solid #704049;}
QPushButton#danger:hover {background:#5b3039;}
QPushButton:disabled,QPushButton#primary:disabled,QPushButton#danger:disabled {
 background:#2d2e34;color:#9396a4;border-color:#3a3b42;}
QPushButton:focus,QPushButton#primary:focus,QPushButton#danger:focus {border-color:#85c9ff;}
QPushButton#choice {padding:0; border:1px solid transparent; background:transparent; border-radius:8px;text-align:left;}
QPushButton#choice:hover {background:rgba(195,218,255,17);}
QPushButton#choice:checked {background:rgba(71,143,212,32);}
QPushButton#choice:focus {border-color:#72baf4;}
QPushButton#choice:pressed {background:rgba(92,163,221,48);}
QLabel#choiceTitle {font-weight:600;font-size:13px;}
QLabel#choiceText {font-size:12px;color:#bebfc9;}
QLabel#key {color:#a2a6b3;font-size:12px;}
QTableWidget, QListWidget {padding:3px;outline:0;alternate-background-color:#29292f;selection-background-color:#344f69;selection-color:white;}
QTableWidget::item,QListWidget::item {padding:5px 7px;border-bottom:1px solid #34343b;}
QTableWidget::item:selected, QListWidget::item:selected {background:#344f69;color:#f7fbff;}
QTableWidget::item:focus {border:1px solid #75baf8;}
QHeaderView::section {background:#2c2d33;padding:8px 7px;border:0;border-bottom:1px solid #414248;
 font:600 12px "Segoe UI";color:#c9cbd6;}
QHeaderView,QTableCornerButton::section {background:#2c2d33;border:0;}
QPlainTextEdit,QLineEdit,QComboBox,QSpinBox,QComboBox QAbstractItemView {
 background:#232429;border:1px solid #42434b;border-radius:8px;padding:7px;
 selection-background-color:#36597a;selection-color:white;color:#f4f4f6;}
QLineEdit:focus,QPlainTextEdit:focus,QComboBox:focus,QSpinBox:focus {border-color:#75baf8;}
QComboBox QAbstractItemView {background:#2d2e34;outline:0; padding:4px;}
QComboBox:disabled,QLineEdit:disabled,QSpinBox:disabled {color:#a3a6b0;background:#292a2f;}
QProgressBar {border:0;border-radius:3px;background:#383942;max-height:6px;min-height:6px;}
QProgressBar::chunk {background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #488ed1,stop:1 #84caff);border-radius:3px;}
QScrollBar {background:#232429;border:0;}
QScrollBar:vertical {width:10px;} QScrollBar:horizontal {height:10px;}
QScrollBar::handle {background:#575b65;border-radius:4px;min-height:28px;min-width:28px;}
QScrollBar::handle:hover {background:#747986;}
QScrollBar::add-line,QScrollBar::sub-line,QScrollBar::sub-page,QScrollBar::add-page {background:transparent;border:0;height:0;width:0;}
QToolTip {color:#f3f4f7;background:#34363f;border:1px solid #585a64;padding:5px;}
QTabWidget::pane {border:0;}
QTabBar::tab {background:#2c2d34;padding:8px 10px;margin-right:4px;border-radius:7px;color:#d4d7e1;}
QTabBar::tab:hover {background:#393b46;}
QTabBar::tab:selected {background:#355673;color:white;}
QTabBar::tab:focus {border:1px solid #82c6ff;}
QTabBar QToolButton {background:#34353f;}
"""


def icon(name, color="#82c7ff", size=48):
    """Нарисовать значок средствами Qt в указанном цвете и масштабе."""
    image = QPixmap(size, size)
    image.fill(Qt.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(size / 24, size / 24)
    p.setPen(QPen(QColor(color), 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))

    def line(*points):
        """Соединить вершины ломаной в системе координат значка."""
        p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))

    if name == "brand":
        p.setBrush(QColor("#375876"))
        p.drawPolygon(
            QPolygonF(
                [
                    QPointF(x, y)
                    for x, y in [
                        (12, 2),
                        (21, 5),
                        (20, 14),
                        (17, 19),
                        (12, 22),
                        (7, 19),
                        (4, 14),
                        (3, 5),
                    ]
                ]
            )
        )
        p.setPen(QPen(QColor("#bfe4ff"), 2.1, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        line((8, 11), (11, 14), (16, 8))
    elif name == "bolt":
        line((13, 2), (4, 14), (11, 14), (10, 22), (20, 9), (13, 9), (13, 2))
    elif name == "disk":
        p.drawRoundedRect(3, 3, 18, 18, 4, 4)
        p.drawEllipse(7, 6, 10, 10)
        p.drawEllipse(11, 10, 2, 2)
        line((15, 18), (18, 18))
    elif name == "boot":
        line((3, 14), (6, 5), (18, 5), (21, 14))
        p.drawRoundedRect(3, 13, 18, 6, 2, 2)
        line((16, 16), (18, 16))
        line((10, 9), (14, 9))
    elif name == "files":
        p.drawRoundedRect(7, 3, 13, 15, 2, 2)
        line((4, 7), (4, 20), (5, 21), (15, 21))
        for y in (8, 12):
            line((11, y), (16, y))
    elif name == "folder":
        line(
            (3, 7),
            (3, 5),
            (4, 4),
            (10, 4),
            (12, 7),
            (20, 7),
            (21, 8),
            (21, 18),
            (20, 19),
            (4, 19),
            (3, 18),
            (3, 7),
            (12, 7),
        )
    elif name == "image":
        p.drawEllipse(3, 3, 18, 18)
        p.drawEllipse(10, 10, 4, 4)
        p.drawArc(6, 6, 12, 12, 100 * 16, 60 * 16)
        p.drawArc(6, 6, 12, 12, 280 * 16, 60 * 16)
    elif name == "demo":
        line((9, 3), (15, 3))
        line((10, 3), (10, 10), (4, 19), (5, 21), (19, 21), (20, 19), (14, 10), (14, 3))
        line((8, 14), (16, 14))
    elif name == "chevron":
        line((9, 6), (15, 12), (9, 18))
    elif name == "back":
        line((10, 5), (3, 12), (10, 19))
        line((3, 12), (21, 12))
    elif name in ("radio", "selected"):
        p.drawEllipse(3, 3, 18, 18)
        if name == "selected":
            p.setBrush(QColor(color))
            p.drawEllipse(8, 8, 8, 8)
    elif name == "check":
        p.drawEllipse(3, 3, 18, 18)
        line((8, 12), (11, 15), (16, 9))
    elif name == "user":
        p.drawEllipse(8, 3, 8, 8)
        p.drawArc(4, 14, 16, 12, 0, 180 * 16)
    elif name == "dot":
        p.setBrush(QColor(color))
        p.drawEllipse(7, 7, 10, 10)
    elif name == "scan":
        p.drawEllipse(3, 3, 14, 14)
        line((15, 15), (21, 21))
    elif name == "lock":
        p.drawRoundedRect(4, 10, 16, 11, 2, 2)
        p.drawArc(7, 3, 10, 12, 0, 180 * 16)
        line((12, 14), (12, 17))
    elif name == "report":
        p.drawRoundedRect(5, 2, 14, 20, 2, 2)
        for y in (7, 11, 15):
            line((9, y), (15, y))
    elif name == "log":
        p.drawEllipse(3, 3, 18, 18)
        line((12, 7), (12, 12), (16, 14))
    else:
        for x, y in ((8, 6), (15, 12), (9, 18)):
            line((3, y), (x - 2, y))
            line((x + 2, y), (21, y))
            p.drawEllipse(x - 2, y - 2, 4, 4)
    p.end()
    return QIcon(image)


def label(text, style="", wrap=False):
    """Создать подпись с выбранным оформлением и переносом текста."""
    obj = QLabel()
    obj.setTextFormat(Qt.PlainText)
    obj.setObjectName(style)
    obj.setWordWrap(wrap)
    obj.setText(text)
    return obj


def button(text, slot, style=""):
    """Связать кнопку с обработчиком и применить стиль."""
    obj = QPushButton(text)
    obj.setCursor(Qt.PointingHandCursor)
    obj.setObjectName(style)
    obj.clicked.connect(slot)
    return obj


def row(parent, *widgets):
    """Разместить элементы горизонтально с растяжением в свободном месте."""
    layout = QHBoxLayout()
    layout.setSpacing(10)
    parent.addLayout(layout)
    for widget in widgets:
        if widget is None:
            layout.addStretch()
        else:
            layout.addWidget(widget)
    return layout


def card(parent):
    """Добавить оформленную область с внутренней компоновкой."""
    box = QFrame()
    box.setObjectName("card")
    layout = QVBoxLayout(box)
    layout.setContentsMargins(15, 13, 15, 13)
    layout.setSpacing(9)
    parent.addWidget(box)
    return layout


def empty_hint(grid, symbol, title, explanation):
    """Пояснить состояние пустой таблицы и освободить её при появлении строк."""
    area = QWidget(grid.viewport())
    area.setAttribute(Qt.WA_TransparentForMouseEvents)
    overlay = QVBoxLayout(grid.viewport())
    overlay.addStretch()
    overlay.addWidget(area)
    overlay.addStretch()
    body = QVBoxLayout(area)
    body.setSpacing(6)
    body.addWidget(tile(symbol, 34), 0, Qt.AlignCenter)
    body.addWidget(label(title, "heading"), 0, Qt.AlignCenter)
    body.addWidget(label(explanation, "dim"), 0, Qt.AlignCenter)
    grid.model().rowsInserted.connect(lambda: area.setVisible(grid.rowCount() == 0))
    grid.model().rowsRemoved.connect(lambda: area.setVisible(grid.rowCount() == 0))


def table(parent, headers, stretch):
    """Создать таблицу результатов с заданными заголовками и шириной столбцов."""
    grid = QTableWidget(0, len(headers))
    grid.setTextElideMode(Qt.ElideMiddle)
    grid.setHorizontalHeaderLabels(headers)
    grid.verticalHeader().hide()
    grid.setShowGrid(False)
    grid.setEditTriggers(QAbstractItemView.NoEditTriggers)
    grid.setTabKeyNavigation(False)
    grid.setSelectionBehavior(QAbstractItemView.SelectRows)
    grid.setSelectionMode(QAbstractItemView.SingleSelection)
    grid.setWordWrap(False)
    grid.verticalHeader().setDefaultSectionSize(40)
    grid.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
    grid.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.Stretch)
    parent.addWidget(grid, 1)
    return grid


def fill(grid, rows):
    """Заполнить ячейки таблицы значениями строк для просмотра."""
    grid.setRowCount(0)
    for i, values in enumerate(rows):
        grid.insertRow(i)
        for j, value in enumerate(values):
            item = QTableWidgetItem(str(value))
            from html import escape

            item.setToolTip("<qt>" + escape(str(value)) + "</qt>")
            grid.setItem(i, j, item)
    if grid.rowCount():
        grid.selectRow(0)


def tile(name, size=30):
    """Показать голубой знак на матовой подложке."""
    obj = label("", "tile")
    obj.setFixedSize(size, size)
    obj.setAlignment(Qt.AlignCenter)
    obj.setPixmap(icon(name).pixmap(19, 19))
    return obj


def divider(parent, inset=0):
    """Добавить тонкую границу, отступив от закругления панели."""
    rule = QFrame()
    rule.setObjectName("rule")
    rule.setFixedHeight(1)
    line = QHBoxLayout()
    line.setContentsMargins(inset, 0, inset, 0)
    line.addWidget(rule)
    parent.addLayout(line)


class Choice(QPushButton):
    """Целиком нажимаемая строка с подписью, пояснением и индикатором выбора."""

    def __init__(self, parent, key, title, detail, hint, slot, selectable=False):
        """Использовать обычную кнопку Qt для клавиатуры и экранного диктора."""
        super().__init__()
        self.setObjectName("choice")
        self.setAccessibleName(title)
        self.setAccessibleDescription(detail)
        self.setToolTip(title + ("  ·  " + hint if hint else ""))
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(43)
        self.setMaximumHeight(58)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setCheckable(selectable)
        self.clicked.connect(slot)
        line = QHBoxLayout(self)
        line.setContentsMargins(10, 2, 12, 2)
        line.setSpacing(10)
        line.addWidget(tile(key))
        words = QVBoxLayout()
        words.setSpacing(0)
        words.addStretch()
        words.addWidget(label(title, "choiceTitle"))
        words.addWidget(label(detail, "choiceText"))
        words.addStretch()
        line.addLayout(words, 1)
        if hint:
            line.addWidget(label(hint, "key"))
        self.mark = label("")
        line.addWidget(self.mark)
        self.indicate(False)
        self.toggled.connect(self.indicate)
        for obj in self.findChildren(QLabel):
            obj.setAttribute(Qt.WA_TransparentForMouseEvents)
        if parent.count():
            divider(parent, 10)
        parent.addWidget(self, 1)

    def indicate(self, active):
        """Показывать один выбранный режим или переход к диалогу."""
        symbol = ("selected" if active else "radio") if self.isCheckable() else "chevron"
        color = "#82c8ff" if active else "#a5a9b5"
        self.mark.setPixmap(icon(symbol, color).pixmap(18, 18))


def group(parent, title):
    """Сгруппировать действия в общей стеклянной панели."""
    parent.addWidget(label(title, "section"))
    box = QFrame()
    box.setObjectName("group")
    lines = QVBoxLayout(box)
    lines.setSpacing(0)
    lines.setContentsMargins(3, 3, 3, 3)
    parent.addWidget(box, 3)
    return lines


def dark_caption(window):
    """Запросить тёмную системную рамку своего окна, сохранив штатное управление Windows."""
    import ctypes
    import sys

    if sys.platform != "win32" or window.testAttribute(Qt.WA_DontShowOnScreen):
        return
    try:
        apply = ctypes.WinDLL("dwmapi").DwmSetWindowAttribute
        apply.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
        for attr, value in ((20, 1), (35, 0x221510)):
            data = ctypes.c_uint(value)
            apply(int(window.winId()), attr, ctypes.byref(data), ctypes.sizeof(data))
    except (OSError, AttributeError):
        return


def dark_palette(app):
    """Оформить встроенные элементы Qt, включая раскрывающиеся списки и диалоги."""
    app.styleHints().setColorScheme(Qt.ColorScheme.Dark)
    palette = app.palette()
    for role, value in {
        QPalette.Window: "#1e1e22",
        QPalette.WindowText: "#f4f4f6",
        QPalette.Base: "#24242a",
        QPalette.Text: "#f4f4f6",
        QPalette.Button: "#33353b",
        QPalette.ButtonText: "#f4f4f6",
        QPalette.Highlight: "#355878",
        QPalette.HighlightedText: "#ffffff",
        QPalette.PlaceholderText: "#9fa4b2",
        QPalette.Link: "#80c3ff",
        QPalette.ToolTipBase: "#34363f",
        QPalette.ToolTipText: "#f3f4f7",
    }.items():
        palette.setColor(role, QColor(value))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)
