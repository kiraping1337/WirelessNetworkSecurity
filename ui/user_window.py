
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QFont, QIcon
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QLabel, QMessageBox, QDialog,
    QDialogButtonBox, QFrame, QGridLayout, QLineEdit,
    QFormLayout, QTabWidget, QCheckBox, QSpinBox,
    QSystemTrayIcon, QMenu,
)
from PyQt6.QtWidgets import QStyledItemDelegate, QStyle

import db
from icon import create_app_icon
from scanner import (ScanWorker, connect_to_network,
                     SECURITY_COLORS, SECURITY_ADVICE, is_open_network)
from ui.bt_window import BtTab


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

UNSAFE_LEVELS = {"Небезопасно", "Слабо"}


def _make_icon() -> QIcon:
    return create_app_icon(64)


class NetworkDetailDialog(QDialog):
    def __init__(self, parent, net: dict):
        super().__init__(parent)
        security = net.get("security", "Неизвестно")
        color    = SECURITY_COLORS.get(security, (180, 180, 180))
        advice   = SECURITY_ADVICE.get(security, "")

        self.setWindowTitle("Карточка сети")
        self.setFixedSize(460, 380)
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

        ssid_label = QLabel(net.get("SSID", "Неизвестная сеть"))
        ssid_font  = QFont()
        ssid_font.setPointSize(14)
        ssid_font.setBold(True)
        ssid_label.setFont(ssid_font)
        ssid_label.setStyleSheet("color: white; background: transparent;")
        h_layout.addWidget(ssid_label)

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

        fields = [
            ("Аутентификация",  net.get("auth",       "—")),
            ("Шифрование",      net.get("encryption", "—")),
            ("Уровень сигнала", f"{net.get('signal', 0)}%"),
            ("Радиотип",        net.get("radio",    "—")),
            ("Канал",           net.get("channel",  "—")),
        ]
        for row_i, (label, value) in enumerate(fields):
            lbl = QLabel(f"<b>{label}:</b>")
            val = QLabel(value)
            val.setWordWrap(True)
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
        body_layout.addWidget(advice_label)

        body_layout.addStretch()
        root.addWidget(body)

        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(self.reject)
        btns.setContentsMargins(12, 0, 12, 0)
        root.addWidget(btns)


class PasswordDialog(QDialog):
    def __init__(self, parent, ssid: str, security: str):
        super().__init__(parent)
        self.setWindowTitle("Подключение к сети")
        self.setFixedSize(380, 180)
        self.setModal(True)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 16, 20, 16)

        layout.addWidget(QLabel(f"<b>Сеть:</b> {ssid}"))
        layout.addWidget(QLabel(f"<b>Безопасность:</b> {security}"))

        form = QFormLayout()
        self.pass_input = QLineEdit()
        self.pass_input.setPlaceholderText("Введите пароль Wi-Fi")
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_input.returnPressed.connect(self.accept)
        form.addRow("Пароль:", self.pass_input)
        layout.addLayout(form)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok |
            QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def get_password(self) -> str:
        return self.pass_input.text()


class ChangePasswordDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Смена пароля")
        self.setFixedSize(360, 200)
        self.setModal(True)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 16, 20, 16)

        form = QFormLayout()

        self.old_input = QLineEdit()
        self.old_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.old_input.setPlaceholderText("Введите текущий пароль")
        form.addRow("Текущий пароль:", self.old_input)

        self.new_input = QLineEdit()
        self.new_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_input.setPlaceholderText("Минимум 6 символов")
        form.addRow("Новый пароль:", self.new_input)

        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_input.setPlaceholderText("Повторите новый пароль")
        self.confirm_input.returnPressed.connect(self.accept)
        form.addRow("Подтверждение:", self.confirm_input)

        layout.addLayout(form)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok |
            QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def get_old_password(self) -> str:
        return self.old_input.text()

    def get_new_password(self) -> str:
        return self.new_input.text()

    def get_confirm_password(self) -> str:
        return self.confirm_input.text()


class WifiTab(QWidget):

    def __init__(self, conn, user_id: int, tray_icon: QSystemTrayIcon):
        super().__init__()
        self.conn       = conn
        self.user_id    = user_id
        self.tray_icon  = tray_icon
        self.networks: list[dict] = []
        self._known_unsafe: set   = set()
        self._auto_timer  = QTimer(self)
        self._auto_timer.timeout.connect(self._auto_scan)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        btn_row = QHBoxLayout()

        self.btn_scan = QPushButton("Сканировать сети")
        self.btn_scan.clicked.connect(self._start_scan)
        btn_row.addWidget(self.btn_scan)

        self.btn_connect = QPushButton("Подключиться")
        self.btn_connect.clicked.connect(self._connect_network)
        btn_row.addWidget(self.btn_connect)

        self.btn_detail = QPushButton("Подробнее")
        self.btn_detail.clicked.connect(self._show_detail)
        btn_row.addWidget(self.btn_detail)

        btn_row.addStretch()
        layout.addLayout(btn_row)

        auto_row = QHBoxLayout()

        self.auto_check = QCheckBox("Автосканирование каждые")
        self.auto_check.toggled.connect(self._toggle_auto)
        auto_row.addWidget(self.auto_check)

        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(1, 60)
        self.interval_spin.setValue(5)
        self.interval_spin.setSuffix(" мин")
        self.interval_spin.setFixedWidth(90)
        auto_row.addWidget(self.interval_spin)

        self.auto_status = QLabel("Автосканирование выключено")
        self.auto_status.setStyleSheet("color: gray;")
        auto_row.addWidget(self.auto_status)

        auto_row.addStretch()
        layout.addLayout(auto_row)

        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(
            ["SSID", "Аутентификация", "Шифрование", "Сигнал, %", "Канал", "Безопасность"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.doubleClicked.connect(self._show_detail)
        self.table.setItemDelegateForColumn(5, SecurityColorDelegate(self.table))
        layout.addWidget(self.table)

        self.status_label = QLabel("Нажмите «Сканировать сети» для начала работы.")
        layout.addWidget(self.status_label)

    def _toggle_auto(self, enabled: bool):
        if enabled:
            interval_ms = self.interval_spin.value() * 60 * 1000
            self._auto_timer.start(interval_ms)
            self.interval_spin.setEnabled(False)
            self.auto_status.setText(
                f"Автосканирование активно — каждые {self.interval_spin.value()} мин"
            )
            self.auto_status.setStyleSheet("color: green;")
            self._auto_scan()
        else:
            self._auto_timer.stop()
            self.interval_spin.setEnabled(True)
            self.auto_status.setText("Автосканирование выключено")
            self.auto_status.setStyleSheet("color: gray;")

    def _auto_scan(self):
        if not self.btn_scan.isEnabled():
            return  # Скан уже идёт
        self._start_scan(auto=True)

    def _start_scan(self, auto: bool = False):
        self.btn_scan.setEnabled(False)
        if not auto:
            self.status_label.setText("Сканирование…")
        self.worker = ScanWorker()
        self.worker.finished.connect(lambda nets: self._on_scan_done(nets, auto))
        self.worker.error.connect(self._on_scan_error)
        if not auto:
            self.worker.progress.connect(self.status_label.setText)
        self.worker.start()

    def _on_scan_done(self, networks: list, auto: bool = False):
        self.networks = networks
        self.btn_scan.setEnabled(True)
        self._populate_table(networks)

        if not auto:
            self.status_label.setText(f"Найдено сетей: {len(networks)}")

        try:
            db.save_scan_results(self.conn, self.user_id, networks)
        except Exception as e:
            print(f"[db] Ошибка сохранения WiFi: {e}")

        self._check_unsafe(networks)

    def _check_unsafe(self, networks: list):
        new_unsafe = []
        for net in networks:
            ssid     = net.get("SSID", "")
            security = net.get("security", "")
            if security in UNSAFE_LEVELS and ssid not in self._known_unsafe:
                new_unsafe.append((ssid, security))
                self._known_unsafe.add(ssid)

        if not new_unsafe:
            return

        if len(new_unsafe) == 1:
            ssid, level = new_unsafe[0]
            title = "⚠️ Обнаружена небезопасная сеть"
            msg   = f"Сеть «{ssid}» — {level}"
        else:
            title = f"⚠️ Обнаружено {len(new_unsafe)} небезопасных сетей"
            msg   = ", ".join(f"«{s}»" for s, _ in new_unsafe[:3])

        self.tray_icon.showMessage(
            title, msg,
            QSystemTrayIcon.MessageIcon.Warning,
            5000
        )

    def _on_scan_error(self, msg: str):
        self.btn_scan.setEnabled(True)
        self.status_label.setText("Ошибка сканирования.")
        QMessageBox.critical(self, "Ошибка сканирования", msg)

    def _populate_table(self, networks: list):
        self.table.setRowCount(0)
        for net in networks:
            row = self.table.rowCount()
            self.table.insertRow(row)
            security = net.get("security", "Неизвестно")
            bg_color   = QColor(*SECURITY_COLORS.get(security, (200, 200, 200)))
            r, g, b = SECURITY_COLORS.get(security, (200, 200, 200))
            luminance = 0.299*r + 0.587*g + 0.114*b
            text_color = QColor(255, 255, 255) if luminance < 160 else QColor(30, 30, 30)

            cells = [
                net.get("SSID", ""),
                net.get("auth", ""),
                net.get("encryption", ""),
                str(net.get("signal", 0)),
                net.get("channel", ""),
                security,
            ]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if col == 5:
                    item.setData(Qt.ItemDataRole.BackgroundRole, bg_color)
                    if security in ("Удовлетворительно", "Неизвестно"):
                        txt_col = QColor(30, 30, 30)
                    else:
                        txt_col = QColor(255, 255, 255)
                    item.setData(Qt.ItemDataRole.ForegroundRole, txt_col)
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.table.setItem(row, col, item)

    def _connect_network(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "Внимание", "Выберите сеть в таблице.")
            return

        net        = self.networks[row]
        ssid       = net.get("SSID", "")
        auth       = net.get("auth", "")
        encryption = net.get("encryption", "")
        security   = net.get("security", "Неизвестно")

        if security == "Слабо":
            reply = QMessageBox.warning(
                self, "Слабая защита",
                f"Сеть «{ssid}» использует устаревший протокол WEP.\n"
                "Подключение небезопасно. Всё равно продолжить?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        if is_open_network(auth):
            reply = QMessageBox.warning(
                self, "Небезопасная сеть",
                f"Сеть «{ssid}» — открытая.\n"
                "Весь трафик передаётся без шифрования.\n\n"
                "Рекомендуется использовать VPN.\n\n"
                "Всё равно подключиться?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                try:
                    db.write_log(self.conn, self.user_id, None, ssid,
                                 "Отклонено пользователем: открытая сеть")
                except Exception:
                    pass
                return
            password = ""
        else:
            dlg = PasswordDialog(self, ssid, security)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            password = dlg.get_password()
            if not password:
                QMessageBox.warning(self, "Ошибка", "Пароль не может быть пустым.")
                return
            if len(password) < 8:
                QMessageBox.warning(self, "Ошибка",
                                    "Пароль Wi-Fi должен содержать минимум 8 символов.")
                return
            if len(password) > 63:
                QMessageBox.warning(self, "Ошибка",
                                    "Пароль Wi-Fi не может быть длиннее 63 символов.")
                return

        self.status_label.setText(f"Подключение к «{ssid}»…")
        self.btn_connect.setEnabled(False)

        ok, msg = connect_to_network(ssid, auth, encryption, password)

        self.btn_connect.setEnabled(True)
        self.status_label.setText(msg)

        if ok:
            QMessageBox.information(self, "Успешно", msg)
        else:
            QMessageBox.warning(self, "Ошибка подключения", msg)

        try:
            db.write_log(self.conn, self.user_id, None, ssid,
                         f"{'Подключено' if ok else 'Ошибка'}: {msg}")
        except Exception as e:
            print(f"[db] Лог не записан: {e}")

    def _show_detail(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.networks):
            QMessageBox.information(self, "Подробнее", "Сначала выберите сеть.")
            return
        NetworkDetailDialog(self, self.networks[row]).exec()


class UserWindow(QMainWindow):
    def __init__(self, conn, user_id: int):
        super().__init__()
        self.conn          = conn
        self.user_id       = user_id
        self._login_window = None
        self._init_tray()
        self._init_ui()

    def set_login_window(self, login_window):
        self._login_window = login_window

    def _init_tray(self):
        self.tray_icon = QSystemTrayIcon(self)
        self.tray_icon.setIcon(_make_icon())
        self.tray_icon.setToolTip("Wireless Network Security")

        tray_menu = QMenu()

        action_show = tray_menu.addAction("Открыть")
        action_show.triggered.connect(self._show_from_tray)

        tray_menu.addSeparator()

        action_quit = tray_menu.addAction("Выйти из программы")
        action_quit.triggered.connect(self._quit_app)

        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self.tray_icon.show()

    def _show_from_tray(self):
        self.showNormal()
        self.activateWindow()

    def _on_tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self._show_from_tray()

    def _quit_app(self):
        self.tray_icon.hide()
        from PyQt6.QtWidgets import QApplication
        QApplication.quit()

    def _init_ui(self):
        self.setWindowTitle(
            f"Wireless Network Security: "
            f"Пользователь (ID: {self.user_id})"
        )
        self.resize(1000, 580)

        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(6, 6, 6, 6)

        self.tab_widget = QTabWidget()

        self.wifi_tab = WifiTab(self.conn, self.user_id, self.tray_icon)
        self.tab_widget.addTab(self.wifi_tab, "Wi-Fi")

        self.bt_tab = BtTab(self.conn, self.user_id)
        self.tab_widget.addTab(self.bt_tab, "Bluetooth")

        corner_widget = QWidget()
        corner_layout = QHBoxLayout(corner_widget)
        corner_layout.setContentsMargins(0, 0, 4, 0)
        corner_layout.setSpacing(4)

        btn_change_pass = QPushButton("Сменить пароль")
        btn_change_pass.clicked.connect(self._change_password)
        btn_change_pass.setStyleSheet("padding: 4px 14px; font-size: 13px; min-height: 20px; max-height: 22px;")
        corner_layout.addWidget(btn_change_pass)

        btn_logout = QPushButton("Выйти из аккаунта")
        btn_logout.setProperty("secondary", True)
        btn_logout.clicked.connect(self._logout)
        btn_logout.setStyleSheet(
            "padding: 4px 14px; font-size: 13px; min-height: 20px; max-height: 22px;")
        corner_layout.addWidget(btn_logout)

        self.tab_widget.setCornerWidget(corner_widget, Qt.Corner.TopRightCorner)

        root_layout.addWidget(self.tab_widget)

    def closeEvent(self, event):
        event.ignore()
        self.hide()
        self.tray_icon.showMessage(
            "Wireless Network Security",
            "Программа свёрнута в трей. Автосканирование продолжается.",
            QSystemTrayIcon.MessageIcon.Information,
            3000
        )

    def _change_password(self):
        from config import check_password, hash_password
        dlg = ChangePasswordDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        old_pass     = dlg.get_old_password()
        new_pass     = dlg.get_new_password()
        confirm_pass = dlg.get_confirm_password()

        try:
            row = db.get_user(self.conn, self._get_username())
            if not row or not check_password(old_pass, row[1]):
                QMessageBox.critical(self, "Ошибка", "Неверный текущий пароль.")
                return
        except Exception as e:
            QMessageBox.critical(self, "Ошибка БД", str(e))
            return

        if len(new_pass) < 6:
            QMessageBox.warning(self, "Ошибка", "Новый пароль должен содержать минимум 6 символов.")
            return
        if new_pass != confirm_pass:
            QMessageBox.warning(self, "Ошибка", "Пароли не совпадают.")
            return
        if new_pass == old_pass:
            QMessageBox.warning(self, "Ошибка", "Новый пароль совпадает со старым.")
            return

        try:
            db.change_user_password(self.conn, self.user_id, hash_password(new_pass))
            QMessageBox.information(self, "Готово", "Пароль успешно изменён.")
        except Exception as e:
            self.conn.rollback()
            QMessageBox.critical(self, "Ошибка БД", str(e))

    def _get_username(self) -> str:
        try:
            cur = self.conn.cursor()
            cur.execute("SELECT name FROM users WHERE user_id = %s", (self.user_id,))
            row = cur.fetchone()
            return row[0] if row else ""
        except Exception:
            self.conn.rollback()
            return ""

    def _logout(self):
        self.wifi_tab._auto_timer.stop()
        self.wifi_tab.auto_check.setChecked(False)
        self.tray_icon.hide()

        if self._login_window:
            self._login_window.name_input.clear()
            self._login_window.pass_input.clear()
            self._login_window.show()
        self.close()
        self.closeEvent = lambda e: e.accept()
