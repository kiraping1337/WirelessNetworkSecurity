from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QLineEdit,
    QPushButton, QComboBox, QMessageBox, QHBoxLayout,
)
from PyQt6.QtCore import Qt

import db
from config import check_password, hash_password
from ui.user_window  import UserWindow
from ui.admin_window import AdminWindow


class LoginWindow(QWidget):
    def __init__(self, conn):
        super().__init__()
        self.conn              = conn
        self._user_logged_in   = False
        self._init_ui()

    def _init_ui(self):
        self.setWindowTitle("Wireless Network Security Вход")
        self.setFixedSize(380, 350)
        self.setWindowFlags(Qt.WindowType.Window)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(30, 20, 30, 20)

        title = QLabel("<b>Автоматизированная система мониторинга безопасности беспроводных сетей</b>")
        title.setWordWrap(True)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        layout.addWidget(QLabel("Роль:"))
        self.role_combo = QComboBox()
        self.role_combo.addItems(["Пользователь", "Администратор"])
        layout.addWidget(self.role_combo)

        layout.addWidget(QLabel("Имя пользователя:"))
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("Введите имя")
        layout.addWidget(self.name_input)

        layout.addWidget(QLabel("Пароль:"))
        self.pass_input = QLineEdit()
        self.pass_input.setPlaceholderText("Введите пароль")
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_input.returnPressed.connect(self._handle_login)
        layout.addWidget(self.pass_input)

        self.hint_label = QLabel(
            "<small><i>Если входите впервые — аккаунт создастся автоматически.</i></small>"
        )
        self.hint_label.setWordWrap(True)
        self.role_combo.currentTextChanged.connect(self._on_role_changed)
        layout.addWidget(self.hint_label)

        btn_row = QHBoxLayout()
        btn_exit = QPushButton("Выход")
        btn_exit.setProperty("secondary", True)
        btn_exit.clicked.connect(self.close)
        btn_row.addWidget(btn_exit)

        btn_login = QPushButton("Войти")
        btn_login.setDefault(True)
        btn_login.clicked.connect(self._handle_login)
        btn_row.addWidget(btn_login)

        layout.addLayout(btn_row)

    def _on_role_changed(self, text: str):
        self.hint_label.setVisible(text == "Пользователь")

    def _handle_login(self):
        role     = self.role_combo.currentText()
        name     = self.name_input.text().strip()
        password = self.pass_input.text()

        if not name:
            QMessageBox.warning(self, "Ошибка", "Введите имя пользователя.")
            return
        if not password:
            QMessageBox.warning(self, "Ошибка", "Введите пароль.")
            return

        try:
            if role == "Пользователь":
                self._login_user(name, password)
            else:
                self._login_admin(name, password)
        except Exception as e:
            self.conn.rollback()
            QMessageBox.critical(self, "Ошибка БД", str(e))

    def _login_user(self, name: str, password: str):
        row = db.get_user(self.conn, name)

        if row is None:
            reply = QMessageBox.question(
                self, "Новый пользователь",
                f"Пользователь «{name}» не найден.\nЗарегистрировать новый аккаунт?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
            uid = db.create_user(self.conn, name, hash_password(password))
            self._open(UserWindow(self.conn, uid))
        else:
            uid, stored_hash = row
            if not check_password(password, stored_hash):
                QMessageBox.critical(self, "Ошибка", "Неверный пароль.")
                self.pass_input.clear()
                self.pass_input.setFocus()
                return
            self._open(UserWindow(self.conn, uid))

    def _login_admin(self, name: str, password: str):
        row = db.get_admin(self.conn, name)
        if not row:
            QMessageBox.critical(self, "Ошибка", "Администратор не найден.")
            return
        admin_id, stored_hash = row
        if not check_password(password, stored_hash):
            QMessageBox.critical(self, "Ошибка", "Неверный пароль.")
            self.pass_input.clear()
            self.pass_input.setFocus()
            return
        self._open(AdminWindow(self.conn, admin_id))

    def _open(self, window):
        self._next             = window
        self._user_logged_in   = True
        if hasattr(window, 'set_login_window'):
            window.set_login_window(self)
        window.show()
        self.close()

    def closeEvent(self, event):
        from PyQt6.QtWidgets import QApplication
        event.accept()
        if not self._user_logged_in:
            QApplication.quit()
        else:
            self._user_logged_in = False
