import sys
import psycopg2
from PyQt6.QtCore import QTranslator, QLibraryInfo
from PyQt6.QtWidgets import QApplication, QMessageBox

from db import get_connection
from icon import create_app_icon
from ui.login_window import LoginWindow


def main():
    def exception_hook(exctype, value, tb):
        import traceback
        print("".join(traceback.format_exception(exctype, value, tb)))

        from PyQt6.QtWidgets import QMessageBox
        QMessageBox.critical(None, "Ошибка",
                             "".join(traceback.format_exception(exctype, value, tb)))
        sys.exit(1)

    sys.excepthook = exception_hook


    app = QApplication(sys.argv)
    app.setApplicationName("Wireless Network Security")
    app.setQuitOnLastWindowClosed(False)

    translator = QTranslator()
    path = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    translator.load(f"qtbase_ru", path)
    app.installTranslator(translator)

    icon = create_app_icon(64)
    app.setWindowIcon(icon)


    from style import APP_STYLE
    app.setStyleSheet(APP_STYLE)

    try:
        conn = get_connection()
    except psycopg2.Error as e:
        QMessageBox.critical(
            None, "Ошибка подключения к БД",
            f"Не удалось подключиться к базе данных.\n\n{e}\n\n"
            "Проверьте параметры в файле .env"
        )
        return

    login = LoginWindow(conn)
    login.show()

    exit_code = app.exec()
    conn.close()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
