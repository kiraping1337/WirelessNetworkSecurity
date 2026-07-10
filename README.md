# Wireless Network Security

![Python](https://img.shields.io/badge/Python-3.12-blue)
![PyQt6](https://img.shields.io/badge/PyQt6-Desktop-green)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-blue)
![Windows](https://img.shields.io/badge/Platform-Windows-lightgrey)

## О проекте

**Wireless Network Security** – десктопное приложение для мониторинга безопасности беспроводных сетей и Bluetooth-устройств, разработанное на **Python** с использованием **PyQt6**.

Приложение объединяет инструменты анализа Wi-Fi и Bluetooth в едином интерфейсе, автоматически оценивает уровень безопасности обнаруженных устройств и сетей, сохраняет историю сканирований в PostgreSQL и предоставляет администратору средства просмотра журналов, статистики и управления системой.

Проект ориентирован на использование администраторами и пользователями, которым необходимо быстро оценить безопасность окружающих беспроводных сетей.

> Проект был выполнен в рамках выпускной квалификационной работы

---

# Возможности

## Анализ Wi-Fi

- поиск доступных Wi-Fi сетей;
- определение SSID, BSSID, канала и уровня сигнала;
- определение типа шифрования;
- автоматическая оценка уровня безопасности сети;
- отображение рекомендаций по повышению безопасности;
- подключение к выбранной сети из приложения;
- сохранение результатов сканирования в базе данных.

## Анализ Bluetooth

- поиск Bluetooth Classic и Bluetooth Low Energy устройств;
- определение производителя устройства;
- определение категории устройства;
- определение версии Bluetooth;
- анализ случайного MAC-адреса;
- определение используемого протокола;
- оценка уровня безопасности устройства;
- рекомендации по устранению потенциальных рисков.

## Автоматический мониторинг

- автоматическое повторное сканирование через заданный интервал;
- обновление результатов без участия пользователя;
- отображение новых устройств и сетей;
- уведомление об обнаружении потенциально небезопасных объектов.

## Журнал и история

- хранение результатов сканирований;
- журнал Wi-Fi сетей;
- журнал Bluetooth устройств;
- фильтрация записей;
- экспорт журналов в CSV.

## Статистика

- отображение статистики сканирований;
- визуализация данных с использованием Matplotlib;
- анализ количества обнаруженных сетей и устройств;
- просмотр накопленной истории.

## Администрирование

- регистрация пользователей;
- авторизация;
- разделение ролей пользователя и администратора;
- просмотр журналов;
- управление пользователями.

---

# Используемые технологии

### Язык

![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)

### Работа с базой данных

![Postgres](https://img.shields.io/badge/postgres-%23316192.svg?style=for-the-badge&logo=postgresql&logoColor=white)

### Визуализация

![Matplotlib](https://img.shields.io/badge/Matplotlib-%23ffffff.svg?style=for-the-badge&logo=Matplotlib&logoColor=black)

![NumPy](https://img.shields.io/badge/numpy-%23013243.svg?style=for-the-badge&logo=numpy&logoColor=white)

### Интерфейс

- PyQt6

### Работа с Bluetooth

- Bleak
- WinRT Bluetooth API

### Анализ Wi-Fi

- Windows WLAN (`netsh wlan`)

### Дополнительно

- python-dotenv
- hashlib
- threading

---

# Структура проекта

```text
WirelessNetworkSecurity/
│
├── main.py                # Точка входа
├── scanner.py             # Анализ Wi-Fi
├── bt_scanner.py          # Анализ Bluetooth
├── db.py                  # Работа с PostgreSQL
├── config.py              # Конфигурация приложения
├── style.py               # Стили интерфейса
├── icon.py                # Иконка
├── db_schema.sql          # SQL-схема базы данных
├── requirements.txt
│
└── ui/                    # Интерфейс
    ├── login_window.py
    ├── user_window.py
    ├── admin_window.py
    └── bt_window.py
```

---

# Диаграмма вариантов использования

![use case](img/use_case.png)

# ER диаграмма

## ![er diagram](img/er_diagram.png)

# Скриншоты

## Главное окно пользователя

### Окно авторизации

![login](img/login.png)

### Результаты Wi-Fi сканирования

![scan wifi](img/user_wifi.png)

### Результаты Bluetooth сканирования

![scan bt](img/user_bluetooth.png)

## Панель администратора

### Окно статистики

![admin stat](img/admin_stat.png)

### Журнал событий

![admin log](img/admin_log.png)

---

# Установка

```bash
git clone https://github.com/kiraping1337/WirelessNetworkSecurity.git
cd WirelessNetworkSecurity

python -m venv venv

venv\Scripts\activate

pip install -r requirements.txt
```

Создать базу данных PostgreSQL и выполнить:

```text
db_schema.sql
```

Заполнить параметры подключения в `.env`.

```text
DB_NAME=
DB_USER=
DB_PASSWORD=
DB_HOST=
DB_PORT=
```

Запустить приложение:

```bash
python main.py
```

---

# Особенности проекта

- современный графический интерфейс на PyQt6;
- автоматический анализ уровня безопасности;
- поддержка Wi-Fi и Bluetooth в одном приложении;
- автоматическое сканирование;
- хранение истории в PostgreSQL;
- экспорт журналов в CSV;
- построение статистики;
- разграничение прав пользователей;
- поддержка системного трея;
- уведомления о событиях.

---

# Системные требования

- Windows 10/11
- Python 3.12+
- PostgreSQL
- Bluetooth адаптер
- Wi-Fi адаптер
