import csv
import datetime

import db
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox, QInputDialog,
    QTabWidget, QLabel, QLineEdit, QFileDialog,
    QComboBox,
)
from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import QSystemTrayIcon, QMenu
from icon import create_app_icon

try:
    from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
    from matplotlib.figure import Figure
    HAS_MPL = True
except ImportError:
    HAS_MPL = False


class AdminWindow(QMainWindow):
    def __init__(self, conn, admin_id: int):
        super().__init__()
        self.conn             = conn
        self.admin_id         = admin_id
        self._all_logs: list  = []
        self._all_bt_logs: list = []
        self._login_window    = None
        self._init_ui()
        self._load_logs()
        self._load_bt_logs()

    def set_login_window(self, login_window):
        self._login_window = login_window
        self._init_tray()

    def _make_icon(self) -> QIcon:
        return create_app_icon(64)

    def _init_tray(self):
        self.tray_icon = QSystemTrayIcon(self)
        self.tray_icon.setIcon(self._make_icon())
        self.tray_icon.setToolTip("Wireless Network Security: Администратор")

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

    def closeEvent(self, event):
        event.ignore()
        self.hide()
        self.tray_icon.showMessage(
            "Wireless Network Security",
            "Панель администратора свёрнута в трей.",
            QSystemTrayIcon.MessageIcon.Information,
            3000
        )

    def _init_ui(self):
        self.setWindowTitle(
            f"Wireless Network Security: "
            f"Администратор (ID: {self.admin_id})"
        )
        self.resize(1100, 680)

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        self.tabs.addTab(self._build_logs_tab(),       "Журнал Wi-Fi")
        self.tabs.addTab(self._build_bt_logs_tab(),    "Журнал Bluetooth")
        self.tabs.addTab(self._build_stats_tab(),      "Статистика Wi-Fi")
        self.tabs.addTab(self._build_bt_stats_tab(),   "Статистика Bluetooth")


    def _build_logs_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Поиск:"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("SSID или описание…")
        self.search_input.textChanged.connect(self._apply_filter)
        filter_row.addWidget(self.search_input)

        filter_row.addWidget(QLabel("Статус:"))
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["Все", "Отклонено", "Успешно", "Удалён"])
        self.filter_combo.currentTextChanged.connect(self._apply_filter)
        filter_row.addWidget(self.filter_combo)
        layout.addLayout(filter_row)

        btn_row = QHBoxLayout()
        for label, slot in [
            ("Обновить",      self._load_logs),
            ("Редактировать", self._edit_log),
            ("Удалить",       self._delete_log),
            ("Экспорт CSV",   self._export_csv),
        ]:
            btn = QPushButton(label)
            if label == "Удалить":
                btn.setProperty("danger", True)
            btn.clicked.connect(slot)
            btn_row.addWidget(btn)

        btn_row.addStretch()
        btn_logout = QPushButton("Выйти из аккаунта")
        btn_logout.setProperty("secondary", True)
        btn_logout.clicked.connect(self._logout)
        btn_row.addWidget(btn_logout)
        layout.addLayout(btn_row)

        self.log_table = QTableWidget()
        self.log_table.setColumnCount(6)
        self.log_table.setHorizontalHeaderLabels(
            ["ID", "User ID", "Admin ID", "SSID", "Время", "Описание"]
        )
        self.log_table.verticalHeader().setVisible(False)
        self.log_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.log_table.horizontalHeader().setStretchLastSection(True)
        self.log_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.log_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.log_table)

        self.log_count_label = QLabel("")
        layout.addWidget(self.log_count_label)
        return w

    def _logout(self):
        if hasattr(self, 'tray_icon'):
            self.tray_icon.hide()
        if self._login_window:
            self._login_window.name_input.clear()
            self._login_window.pass_input.clear()
            self._login_window.show()
        self.closeEvent = lambda e: e.accept()
        self.close()

    def _load_logs(self):
        try:
            self._all_logs = db.fetch_all_logs(self.conn)
            self._apply_filter()
        except Exception as e:
            self.conn.rollback()
            QMessageBox.warning(self, "Ошибка БД", str(e))

    def _apply_filter(self):
        text   = self.search_input.text().strip().lower()
        status = self.filter_combo.currentText()
        filtered = []
        for row in self._all_logs:
            ssid = str(row[3]).lower()
            desc = str(row[5]).lower()
            if text and text not in ssid and text not in desc:
                continue
            if status != "Все" and status.lower() not in desc.lower():
                continue
            filtered.append(row)
        self._populate_log_table(filtered)
        self.log_count_label.setText(
            f"Показано записей: {len(filtered)} из {len(self._all_logs)}"
        )

    def _populate_log_table(self, rows: list):
        self.log_table.setRowCount(0)
        for db_row in rows:
            r = self.log_table.rowCount()
            self.log_table.insertRow(r)
            for col, val in enumerate(db_row):
                self.log_table.setItem(r, col, QTableWidgetItem(str(val) if val is not None else ""))

    def _edit_log(self):
        row = self.log_table.currentRow()
        if row < 0:
            return
        log_id   = self.log_table.item(row, 0).text()
        old_desc = self.log_table.item(row, 5).text()
        text, ok = QInputDialog.getText(self, "Редактирование", "Новое описание:", text=old_desc)
        if ok and text:
            try:
                db.update_log_description(self.conn, int(log_id), self.admin_id, text)
                self._load_logs()
            except Exception as e:
                self.conn.rollback()
                QMessageBox.critical(self, "Ошибка", str(e))

    def _delete_log(self):
        row = self.log_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "Информация", "Выберите строку для удаления.")
            return
        log_id    = int(self.log_table.item(row, 0).text())
        ssid      = self.log_table.item(row, 3).text()
        scan_time = self.log_table.item(row, 4).text()
        reply = QMessageBox.question(
            self, "Удаление лога",
            f"Удалить запись #{log_id}?\nДействие будет зафиксировано в журнале.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            try:
                db.delete_log(self.conn, log_id, self.admin_id, ssid, scan_time)
                self._load_logs()
                QMessageBox.information(self, "Готово", "Запись удалена и действие зафиксировано.")
            except Exception as e:
                self.conn.rollback()
                QMessageBox.critical(self, "Ошибка", str(e))

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить журнал", f"wifi_logs_{datetime.date.today()}.csv", "CSV (*.csv)"
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f, delimiter=";")
                writer.writerow(["ID", "User ID", "Admin ID", "SSID", "Время", "Описание"])
                for r in range(self.log_table.rowCount()):
                    writer.writerow([self.log_table.item(r, c).text() for c in range(6)])
            QMessageBox.information(self, "Экспорт", f"Журнал сохранён:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка экспорта", str(e))

    def _build_bt_logs_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Поиск:"))
        self.bt_search_input = QLineEdit()
        self.bt_search_input.setPlaceholderText("Имя устройства или MAC…")
        self.bt_search_input.textChanged.connect(self._apply_bt_filter)
        filter_row.addWidget(self.bt_search_input)
        layout.addLayout(filter_row)

        btn_row = QHBoxLayout()
        for label, slot in [
            ("Обновить",      self._load_bt_logs),
            ("Редактировать", self._edit_bt_log),
            ("Удалить",       self._delete_bt_log),
            ("Экспорт CSV",   self._export_bt_csv),
        ]:
            btn = QPushButton(label)
            if label == "Удалить":
                btn.setProperty("danger", True)
            btn.clicked.connect(slot)
            btn_row.addWidget(btn)
        layout.addLayout(btn_row)

        self.bt_log_table = QTableWidget()
        self.bt_log_table.setColumnCount(7)
        self.bt_log_table.setHorizontalHeaderLabels(
            ["ID", "User ID", "Admin ID", "Устройство", "MAC-адрес", "Время", "Описание"]
        )
        self.bt_log_table.verticalHeader().setVisible(False)
        self.bt_log_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.bt_log_table.horizontalHeader().setStretchLastSection(True)
        self.bt_log_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.bt_log_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.bt_log_table)

        self.bt_log_count_label = QLabel("")
        layout.addWidget(self.bt_log_count_label)
        return w

    def _load_bt_logs(self):
        try:
            self._all_bt_logs = db.fetch_all_bt_logs(self.conn)
            self._apply_bt_filter()
        except Exception as e:
            self.conn.rollback()
            QMessageBox.warning(self, "Ошибка БД", str(e))

    def _apply_bt_filter(self):
        text = self.bt_search_input.text().strip().lower()
        filtered = []
        for row in self._all_bt_logs:
            name = str(row[3]).lower()
            mac  = str(row[4]).lower()
            desc = str(row[6]).lower()
            if text and text not in name and text not in mac and text not in desc:
                continue
            filtered.append(row)
        self._populate_bt_log_table(filtered)
        self.bt_log_count_label.setText(
            f"Показано записей: {len(filtered)} из {len(self._all_bt_logs)}"
        )

    def _populate_bt_log_table(self, rows: list):
        self.bt_log_table.setRowCount(0)
        for db_row in rows:
            r = self.bt_log_table.rowCount()
            self.bt_log_table.insertRow(r)
            for col, val in enumerate(db_row):
                self.bt_log_table.setItem(r, col, QTableWidgetItem(str(val) if val else ""))

    def _edit_bt_log(self):
        row = self.bt_log_table.currentRow()
        if row < 0:
            return
        log_id   = self.bt_log_table.item(row, 0).text()
        old_desc = self.bt_log_table.item(row, 6).text()
        text, ok = QInputDialog.getText(self, "Редактирование", "Новое описание:", text=old_desc)
        if ok and text:
            try:
                db.update_bt_log_description(self.conn, int(log_id), self.admin_id, text)
                self._load_bt_logs()
            except Exception as e:
                self.conn.rollback()
                QMessageBox.critical(self, "Ошибка", str(e))

    def _delete_bt_log(self):
        row = self.bt_log_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "Информация", "Выберите строку для удаления.")
            return
        log_id      = int(self.bt_log_table.item(row, 0).text())
        device_name = self.bt_log_table.item(row, 3).text()
        mac         = self.bt_log_table.item(row, 4).text()
        scan_time   = self.bt_log_table.item(row, 5).text()
        reply = QMessageBox.question(
            self, "Удаление лога", f"Удалить запись #{log_id}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            try:
                db.delete_bt_log(self.conn, log_id, self.admin_id, device_name, mac, scan_time)
                self._load_bt_logs()
            except Exception as e:
                self.conn.rollback()
                QMessageBox.critical(self, "Ошибка", str(e))

    def _export_bt_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить журнал Bluetooth",
            f"bt_logs_{datetime.date.today()}.csv", "CSV (*.csv)"
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f, delimiter=";")
                writer.writerow(["ID", "User ID", "Admin ID", "Устройство", "MAC", "Время", "Описание"])
                for r in range(self.bt_log_table.rowCount()):
                    writer.writerow([self.bt_log_table.item(r, c).text() for c in range(7)])
            QMessageBox.information(self, "Экспорт", f"Журнал сохранён:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка экспорта", str(e))

    def _build_stats_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        btn_refresh = QPushButton("Обновить графики")
        btn_refresh.clicked.connect(self._refresh_charts)
        layout.addWidget(btn_refresh)

        if not HAS_MPL:
            layout.addWidget(QLabel(
                "Для отображения графиков установите matplotlib:\n"
                "    pip install matplotlib"
            ))
            return w

        self.fig = Figure(figsize=(12, 4))
        self.canvas = FigureCanvas(self.fig)
        layout.addWidget(self.canvas)

        self._refresh_charts()
        return w

    def _refresh_charts(self):
        if not HAS_MPL:
            return
        self.fig.clear()

        color_map = {
            "Отлично":           "#00C850",
            "Хорошо":            "#64DC64",
            "Удовлетворительно": "#FFC800",
            "Слабо":             "#FF8C00",
            "Небезопасно":       "#DC3232",
            "Неизвестно":        "#B4B4B4",
        }

        ax1 = self.fig.add_subplot(1, 2, 1)
        try:
            stats = db.fetch_security_stats(self.conn)
        except Exception:
            stats = {}

        if stats:
            labels = list(stats.keys())
            sizes  = list(stats.values())
            colors = [color_map.get(l, "#888") for l in labels]
            ax1.pie(sizes, labels=labels, colors=colors, autopct="%1.0f%%",
                    startangle=90, pctdistance=0.75, labeldistance=1.15)
        else:
            ax1.text(0.5, 0.5, "Нет данных", ha="center", va="center")
        ax1.set_title("Распределение по уровням безопасности", pad=12)

        ax2 = self.fig.add_subplot(1, 2, 2)
        try:
            history = db.fetch_scan_history(self.conn, limit=14)
        except Exception:
            history = []

        if history:
            days   = [str(r[0]) for r in reversed(history)]
            counts = [r[1] for r in reversed(history)]
            bars = ax2.bar(days, counts, color="#4A90D9")
            ax2.set_title("Количество сетей по дням", pad=12)
            ax2.set_xlabel("Дата")
            ax2.set_ylabel("Кол-во сетей")
            ax2.tick_params(axis="x", rotation=45)
            ax2.set_ylim(0, max(counts) * 1.2)
            for bar, count in zip(bars, counts):
                ax2.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + max(counts) * 0.02,
                    str(count), ha="center", va="bottom", fontsize=8,
                )
        else:
            ax2.text(0.5, 0.5, "Нет данных", ha="center", va="center")
            ax2.set_title("История сканирований")

        self.fig.subplots_adjust(left=0.07, right=0.95, bottom=0.2, wspace=0.35)
        self.canvas.draw()

    def _build_bt_stats_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        btn_refresh = QPushButton("Обновить графики")
        btn_refresh.clicked.connect(self._refresh_bt_charts)
        layout.addWidget(btn_refresh)

        if not HAS_MPL:
            layout.addWidget(QLabel(
                "Для отображения графиков установите matplotlib:\n"
                "    pip install matplotlib"
            ))
            return w

        self.bt_fig = Figure(figsize=(12, 4))
        self.bt_canvas = FigureCanvas(self.bt_fig)
        layout.addWidget(self.bt_canvas)

        self._refresh_bt_charts()
        return w

    def _refresh_bt_charts(self):
        if not HAS_MPL:
            return
        self.bt_fig.clear()

        color_map = {
            "Безопасно":          "#00C850",
            "Хорошо":             "#64DC64",
            "Удовлетворительно":  "#FFC800",
            "Небезопасно":        "#DC3232",
            "Неизвестно":         "#B4B4B4",
        }

        ax1 = self.bt_fig.add_subplot(1, 2, 1)
        try:
            bt_stats = db.fetch_bt_security_stats(self.conn)
        except Exception:
            bt_stats = {}

        if bt_stats:
            labels = list(bt_stats.keys())
            sizes  = list(bt_stats.values())
            colors = [color_map.get(l, "#888") for l in labels]
            ax1.pie(sizes, labels=labels, colors=colors, autopct="%1.0f%%",
                    startangle=90, pctdistance=0.75, labeldistance=1.15)
        else:
            ax1.text(0.5, 0.5, "Нет данных", ha="center", va="center")
        ax1.set_title("Распределение по уровням безопасности", pad=12)

        ax2 = self.bt_fig.add_subplot(1, 2, 2)
        try:
            self.conn.rollback()
            cur = self.conn.cursor()
            cur.execute(
                """
                SELECT day, COUNT(*) AS unique_devices
                FROM (
                    SELECT DISTINCT scan_time::date AS day, mac_address
                    FROM bt_scan_results
                ) AS daily_unique
                GROUP BY day
                ORDER BY day DESC
                LIMIT 14
                """
            )
            bt_history = cur.fetchall()
        except Exception:
            bt_history = []

        if bt_history:
            days   = [str(r[0]) for r in reversed(bt_history)]
            counts = [r[1] for r in reversed(bt_history)]
            bars = ax2.bar(days, counts, color="#9B59B6")
            ax2.set_title("Количество устройств по дням", pad=12)
            ax2.set_xlabel("Дата")
            ax2.set_ylabel("Кол-во устройств")
            ax2.tick_params(axis="x", rotation=45)
            ax2.set_ylim(0, max(counts) * 1.2)
            for bar, count in zip(bars, counts):
                ax2.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + max(counts) * 0.02,
                    str(count), ha="center", va="bottom", fontsize=8,
                )
        else:
            ax2.text(0.5, 0.5, "Нет данных", ha="center", va="center")
            ax2.set_title("История сканирований")

        self.bt_fig.subplots_adjust(left=0.07, right=0.95, bottom=0.2, wspace=0.35)
        self.bt_canvas.draw()
