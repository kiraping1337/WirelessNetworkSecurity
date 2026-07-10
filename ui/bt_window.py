
import db
from bt_scanner import (BtScanWorker, PairedBtWorker,
                        BT_SECURITY_COLORS,
                        BT_SECURITY_ADVICE_BLE,
                        BT_SECURITY_ADVICE_CLASSIC)

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QLabel, QMessageBox, QDialog, QDialogButtonBox,
    QFrame, QGridLayout, QTabWidget,
)
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QStyledItemDelegate, QStyle
from PyQt6.QtGui import QColor, QFont


class SecurityColorDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        bg = index.data(Qt.ItemDataRole.BackgroundRole)
        if bg and isinstance(bg, QColor):
            painter.fillRect(option.rect, bg)
            if option.state & QStyle.StateFlag.State_Selected:
                from PyQt6.QtGui import QPen
                painter.setPen(QPen(QColor("#3A7BD5"), 2))
                painter.drawRect(option.rect.adjusted(1, 1, -1, -1))
            fg = index.data(Qt.ItemDataRole.ForegroundRole)
            painter.setPen(fg if fg else QColor(30, 30, 30))
            font = index.data(Qt.ItemDataRole.FontRole)
            if font:
                painter.setFont(font)
            painter.drawText(option.rect, Qt.AlignmentFlag.AlignCenter, index.data())
        else:
            super().paint(painter, option, index)


class BtDetailDialog(QDialog):
    def __init__(self, parent, device: dict):
        super().__init__(parent)
        security = device.get("security", "Неизвестно")
        color    = BT_SECURITY_COLORS.get(security, (180, 180, 180))
        bt_type  = device.get("bt_type", "BLE")

        if bt_type == "Classic BT":
            advice = BT_SECURITY_ADVICE_CLASSIC.get(security, "")
        else:
            advice = BT_SECURITY_ADVICE_BLE.get(security, "")

        self.setWindowTitle("Устройство Bluetooth")
        self.setFixedSize(480, 470)
        self.setModal(True)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 12)
        root.setSpacing(0)

        header = QWidget()
        r, g, b = color
        header.setStyleSheet(f"background-color: rgb({r},{g},{b});")
        header.setFixedHeight(80)
        h_layout = QVBoxLayout(header)
        h_layout.setContentsMargins(16, 10, 16, 10)

        name_label = QLabel(device.get("name", "Неизвестное устройство"))
        name_font  = QFont()
        name_font.setPointSize(13)
        name_font.setBold(True)
        name_label.setFont(name_font)
        name_label.setStyleSheet("color: white; background: transparent;")
        h_layout.addWidget(name_label)

        sec_label = QLabel(f"Уровень безопасности: {security}")
        sec_label.setStyleSheet("color: white; background: transparent;")
        h_layout.addWidget(sec_label)
        root.addWidget(header)

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(16, 12, 16, 4)

        grid = QGridLayout()
        grid.setVerticalSpacing(6)
        grid.setHorizontalSpacing(16)

        random_mac = device.get("random_mac", False)
        cod        = device.get("cod", 0)
        cod_str    = f"{cod:#010x}" if cod else "—"

        fields = [
            ("MAC-адрес",             device.get("address",         "—")),
            ("Тип Bluetooth",         bt_type),
            ("Категория устройства",  device.get("category",        "—")),
            ("Class of Device (CoD)", cod_str),
            ("Тип MAC",               "Рандомный ✓" if random_mac else "Статический ✗"),
            ("Версия протокола",       device.get("ble_version",     "—")),
            ("LE Secure Connections", device.get("secure_conn",     "—")),
            ("Производитель",         device.get("manufacturer",    "—")),
            ("Протокол",              device.get("protocol",        "—")),
            ("Сервисы скрыты",        device.get("services_hidden", "—")),
            ("Статус",                device.get("status",          "—")),
            ("Транслирует имя",       "Да" if device.get("has_name") else "Нет"),
        ]

        if bt_type == "Classic BT":
            fields = [f for f in fields if f[0] not in
                      ("LE Secure Connections", "Производитель",
                       "Сервисы скрыты", "Тип MAC")]

        for row_i, (label, value) in enumerate(fields):
            lbl = QLabel(f"<b>{label}:</b>")
            val = QLabel(str(value))
            val.setWordWrap(True)
            val.setTextFormat(Qt.TextFormat.PlainText)
            grid.addWidget(lbl, row_i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(val, row_i, 1, Qt.AlignmentFlag.AlignTop)

        body_layout.addLayout(grid)

        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setStyleSheet("color: #ddd;")
        body_layout.addWidget(line)

        body_layout.addWidget(QLabel("<b>Рекомендация:</b>"))
        advice_label = QLabel(advice)
        advice_label.setWordWrap(True)
        advice_label.setStyleSheet("color: #444;")
        advice_label.setTextFormat(Qt.TextFormat.PlainText)
        body_layout.addWidget(advice_label)

        body_layout.addStretch()
        root.addWidget(body)

        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(self.reject)
        btns.setContentsMargins(12, 0, 12, 0)
        root.addWidget(btns)


def _write_device_logs(conn, user_id: int, devices: list):
    for dev in devices:
        security = dev.get("security", "")
        if security in ("Небезопасно", "Удовлетворительно"):
            try:
                db.write_bt_log(
                    conn, user_id, None,
                    dev.get("name", ""),
                    dev.get("address", "—"),
                    f"Обнаружено. Статус: {security}. "
                    f"Тип: {dev.get('bt_type', '—')}. "
                    f"MAC: {'Рандомный' if dev.get('random_mac') else 'Статический'}. "
                    f"Версия: {dev.get('ble_version', '—')}."
                )
            except Exception as e:
                print(f"[db] BT лог не записан: {e}")


class ActiveBtTab(QWidget):

    def __init__(self, conn, user_id: int):
        super().__init__()
        self.conn    = conn
        self.user_id = user_id
        self.devices: list[dict] = []
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        btn_row = QHBoxLayout()
        self.btn_scan = QPushButton("Сканировать (BLE + Classic BT)")
        self.btn_scan.clicked.connect(self._start_scan)
        btn_row.addWidget(self.btn_scan)

        self.btn_detail = QPushButton("Подробнее")
        self.btn_detail.clicked.connect(self._show_detail)
        btn_row.addWidget(self.btn_detail)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.table = self._make_table()
        layout.addWidget(self.table)

        self.status_label = QLabel(
            "Нажмите «Сканировать» — обнаруживает BLE и Classic BT устройства (~18 сек)."
        )
        layout.addWidget(self.status_label)

    def _make_table(self) -> QTableWidget:
        t = QTableWidget()
        t.setColumnCount(8)
        t.setHorizontalHeaderLabels([
            "Имя устройства", "MAC-адрес", "Тип BT",
            "Категория", "Версия", "Secure Conn.",
            "Сигнал, %", "Безопасность"
        ])

        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        t.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        t.horizontalHeader().setMinimumSectionSize(80)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.doubleClicked.connect(self._show_detail)
        t.setItemDelegateForColumn(7, SecurityColorDelegate(t))
        return t

    def _start_scan(self):
        self.btn_scan.setEnabled(False)
        self.table.setRowCount(0)
        self.status_label.setText("Сканирование Classic BT (~13 сек)…")
        self.worker = BtScanWorker()
        self.worker.finished.connect(self._on_done)
        self.worker.error.connect(self._on_error)
        self.worker.progress.connect(self.status_label.setText)
        self.worker.start()

    def _on_done(self, devices: list):
        self.devices = devices
        self.btn_scan.setEnabled(True)
        self._populate(devices)
        try:
            db.save_bt_scan_results(self.conn, self.user_id, devices)
        except Exception as e:
            print(f"[db] BT сохранение: {e}")
        _write_device_logs(self.conn, self.user_id, devices)

    def _on_error(self, msg: str):
        self.btn_scan.setEnabled(True)
        self.status_label.setText("Ошибка BLE (Classic BT результаты сохранены).")
        QMessageBox.warning(self, "Ошибка BLE", msg)

    def _populate(self, devices: list):
        self.table.setRowCount(0)
        for dev in devices:
            row      = self.table.rowCount()
            self.table.insertRow(row)
            security = dev.get("security", "Неизвестно")
            color    = QColor(*BT_SECURITY_COLORS.get(security, (200, 200, 200)))
            signal   = str(dev.get("signal", 0)) if dev.get("bt_type") == "BLE" else "—"
            cells = [
                dev.get("name",        ""),
                dev.get("address",     ""),
                dev.get("bt_type",     ""),
                dev.get("category",    ""),
                dev.get("ble_version", ""),
                dev.get("secure_conn", ""),
                signal,
                security,
            ]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if col == 7:
                    item.setData(Qt.ItemDataRole.BackgroundRole, color)
                    sec = dev.get("security", "")
                    if sec in ("Удовлетворительно", "Неизвестно"):
                        txt_col = QColor(30, 30, 30)
                    else:
                        txt_col = QColor(255, 255, 255)
                    item.setData(Qt.ItemDataRole.ForegroundRole, txt_col)
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.table.setItem(row, col, item)

    def _show_detail(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.devices):
            QMessageBox.information(self, "Подробнее", "Сначала выберите устройство.")
            return
        BtDetailDialog(self, self.devices[row]).exec()


class PairedBtTab(QWidget):
    def __init__(self, conn, user_id: int):
        super().__init__()
        self.conn    = conn
        self.user_id = user_id
        self.devices: list[dict] = []
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        btn_row = QHBoxLayout()
        self.btn_load = QPushButton("Загрузить сопряжённые устройства")
        self.btn_load.clicked.connect(self._start_load)
        btn_row.addWidget(self.btn_load)

        self.btn_detail = QPushButton("Подробнее")
        self.btn_detail.clicked.connect(self._show_detail)
        btn_row.addWidget(self.btn_detail)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.table = self._make_table()
        layout.addWidget(self.table)

        self.status_label = QLabel(
            "Показывает все когда-либо сопряжённые устройства — Classic BT и BLE."
        )
        layout.addWidget(self.status_label)

    def _make_table(self) -> QTableWidget:
        t = QTableWidget()
        t.setColumnCount(7)
        t.setHorizontalHeaderLabels([
            "Имя устройства", "MAC-адрес", "Тип BT",
            "Категория", "Статус", "Тип MAC", "Безопасность"
        ])
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        t.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        t.horizontalHeader().setMinimumSectionSize(80)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.doubleClicked.connect(self._show_detail)
        t.setItemDelegateForColumn(6, SecurityColorDelegate(t))
        return t

    def _start_load(self):
        self.btn_load.setEnabled(False)
        self.status_label.setText("Получение данных…")
        self.worker = PairedBtWorker()
        self.worker.finished.connect(self._on_done)
        self.worker.error.connect(self._on_error)
        self.worker.progress.connect(self.status_label.setText)
        self.worker.start()

    def _on_done(self, devices: list):
        self.devices = devices
        self.btn_load.setEnabled(True)
        self._populate(devices)
        _write_device_logs(self.conn, self.user_id, devices)

    def _on_error(self, msg: str):
        self.btn_load.setEnabled(True)
        self.status_label.setText("Ошибка.")
        QMessageBox.critical(self, "Ошибка", msg)

    def _populate(self, devices: list):
        self.table.setRowCount(0)
        for dev in devices:
            row      = self.table.rowCount()
            self.table.insertRow(row)
            security = dev.get("security", "Неизвестно")
            color    = QColor(*BT_SECURITY_COLORS.get(security, (200, 200, 200)))
            random   = dev.get("random_mac", False)
            cells = [
                dev.get("name",     ""),
                dev.get("address",  ""),
                dev.get("bt_type",  ""),
                dev.get("category", ""),
                dev.get("status",   ""),
                "Рандомный" if random else "Статический",
                security,
            ]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if col == 6:
                    item.setData(Qt.ItemDataRole.BackgroundRole, color)
                    sec = dev.get("security", "")
                    if sec in ("Удовлетворительно", "Неизвестно"):
                        txt_col = QColor(30, 30, 30)
                    else:
                        txt_col = QColor(255, 255, 255)
                    item.setData(Qt.ItemDataRole.ForegroundRole, txt_col)
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.table.setItem(row, col, item)

    def _show_detail(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.devices):
            QMessageBox.information(self, "Подробнее", "Сначала выберите устройство.")
            return
        BtDetailDialog(self, self.devices[row]).exec()


class BtTab(QWidget):
    def __init__(self, conn, user_id: int):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        tabs = QTabWidget()
        tabs.addTab(ActiveBtTab(conn, user_id), "В эфире (BLE + Classic)")
        tabs.addTab(PairedBtTab(conn, user_id), "Сопряжённые")
        layout.addWidget(tabs)
