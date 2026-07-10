
APP_STYLE = """

QMainWindow, QWidget, QDialog {
    background-color: #F5F7FA;
    color: #1A1A2E;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 13px;
}

QLabel {
    color: #1A1A2E;
    background: transparent;
}

QLineEdit, QComboBox, QSpinBox {
    background-color: #FFFFFF;
    border: 1px solid #D0D7E3;
    border-radius: 6px;
    padding: 5px 10px;
    color: #1A1A2E;
    selection-background-color: #3A7BD5;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1.5px solid #7AAEE8;
}
QLineEdit::placeholder {
    color: #A0A8B8;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox::down-arrow {
    width: 12px;
    height: 12px;
}
QComboBox QAbstractItemView {
    background-color: #FFFFFF;
    border: 1px solid #D0D7E3;
    selection-background-color: #EBF2FF;
    selection-color: #1A1A2E;
}

QPushButton {
    background-color: #3A7BD5;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 4px 12px;
    font-weight: 600;
    min-height: 26px;
}
QPushButton:hover {
    background-color: #2E6AC4;
}
QPushButton:pressed {
    background-color: #255BB0;
}
QPushButton:disabled {
    background-color: #C5CDD9;
    color: #8A93A2;
}

QPushButton[secondary="true"] {
    background-color: #FFFFFF;
    color: #3A7BD5;
    border: 1.5px solid #3A7BD5;
    padding: 3px 11px;
}
QPushButton[secondary="true"]:hover {
    background-color: #EBF2FF;
    color: #2E6AC4;
    border: 1.5px solid #2E6AC4;
}

QPushButton[danger="true"] {
    background-color: #E53935;
}
QPushButton[danger="true"]:hover {
    background-color: #C62828;
}

QTableWidget {
    background-color: #FFFFFF;
    border: 1px solid #E0E6F0;
    border-radius: 8px;
    gridline-color: #EEF1F7;
}
QTableWidget::item {
    padding: 6px 8px;
    border: none;
}
QTableWidget::item:selected {
    background-color: #D6E4FF;
    color: #1A1A2E;
}
QTableWidget::item:selected:focus {
    background-color: #D6E4FF;
    color: #1A1A2E;
}
QHeaderView::section {
    background-color: #EEF1F7;
    color: #4A5568;
    font-weight: 600;
    padding: 7px 8px;
    border: none;
    border-bottom: 2px solid #D0D7E3;
    border-right: 1px solid #D0D7E3;
}
QHeaderView::section:last {
    border-right: none;
}

QTabWidget::pane {
    border: 1px solid #D0D7E3;
    border-radius: 0px 8px 8px 8px;
    background-color: #FFFFFF;
}
QTabBar::tab {
    background-color: #EEF1F7;
    color: #4A5568;
    padding: 7px 14px;
    border: 1px solid #D0D7E3;
    border-bottom: none;
    border-radius: 6px 6px 0 0;
    margin-right: 2px;
    font-weight: 500;
    min-width: 80px;
}
QTabBar::tab:selected {
    background-color: #FFFFFF;
    color: #3A7BD5;
    font-weight: 700;
    border-top: 2px solid #3A7BD5;
}
QTabBar::tab:hover:!selected {
    background-color: #E3EAF5;
}

QCheckBox {
    spacing: 8px;
    color: #1A1A2E;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1.5px solid #D0D7E3;
    border-radius: 4px;
    background: #FFFFFF;
}
QCheckBox::indicator:checked {
    background-color: #3A7BD5;
    border-color: #3A7BD5;
}

QScrollBar:vertical {
    background: #F5F7FA;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #C5CDD9;
    border-radius: 4px;
    min-height: 30px;
}
QScrollBar::handle:vertical:hover {
    background: #A0A8B8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: #F5F7FA;
    height: 8px;
    border-radius: 4px;
}
QScrollBar::handle:horizontal {
    background: #C5CDD9;
    border-radius: 4px;
}

QMenu {
    background-color: #FFFFFF;
    border: 1px solid #D0D7E3;
    border-radius: 8px;
    padding: 4px;
}
QMenu::item {
    padding: 7px 20px;
    border-radius: 4px;
    color: #1A1A2E;
}
QMenu::item:selected {
    background-color: #EBF2FF;
    color: #3A7BD5;
}
QMenu::separator {
    height: 1px;
    background: #E0E6F0;
    margin: 4px 8px;
}

QDialogButtonBox QPushButton {
    min-width: 80px;
}

QFrame[frameShape="4"] {
    color: #E0E6F0;
}

QToolTip {
    background-color: #1A1A2E;
    color: #FFFFFF;
    border: none;
    padding: 5px 10px;
    border-radius: 4px;
}
"""
