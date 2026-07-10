
import asyncio
import subprocess
import re
import ctypes
import struct
from bleak import BleakScanner
from PyQt6.QtCore import QThread, pyqtSignal


#справочники

KNOWN_SERVICE_DATA = {
    "0000fe2c-0000-1000-8000-00805f9b34fb": ("Google Fast Pair", "BLE 4.2+", True),
    "0000fd6f-0000-1000-8000-00805f9b34fb": ("COVID Exposure",   "BLE 4.2+", True),
    "0000fe9f-0000-1000-8000-00805f9b34fb": ("Google",           "BLE 4.2+", True),
    "0000fe8f-0000-1000-8000-00805f9b34fb": ("ChromeCast",       "BLE 4.2+", True),
    "0000febe-0000-1000-8000-00805f9b34fb": ("Samsung",          "BLE 4.2+", True),
}

KNOWN_MANUFACTURERS = {
    76:  "Apple",    6:   "Microsoft", 117: "Samsung",
    224: "Google",   89:  "Nordic Semiconductor",
    2:   "Intel",    69:  "Qualcomm",
}

DEVICE_TYPE_KEYWORDS = {
    "keyboard":     ("Клавиатура",  "Небезопасно"),
    "клавиатур":    ("Клавиатура",  "Небезопасно"),
    "mouse":        ("Мышь",        "Удовлетворительно"),
    "мышь":         ("Мышь",        "Удовлетворительно"),
    "headphone":    ("Наушники",    "Удовлетворительно"),
    "headset":      ("Гарнитура",   "Удовлетворительно"),
    "earphone":     ("Наушники",    "Удовлетворительно"),
    "наушник":      ("Наушники",    "Удовлетворительно"),
    "speaker":      ("Колонка",     "Удовлетворительно"),
    "колонка":      ("Колонка",     "Удовлетворительно"),
    "phone":        ("Телефон",     "Удовлетворительно"),
    "iphone":       ("Телефон",     "Удовлетворительно"),
    "galaxy":       ("Телефон",     "Удовлетворительно"),
    "xiaomi":       ("Телефон",     "Удовлетворительно"),
    "redmi":        ("Телефон",     "Удовлетворительно"),
    "kiraping":     ("Телефон",     "Удовлетворительно"),
    "lamp":         ("Умный дом",   "Удовлетворительно"),
    "watch":        ("Часы",        "Удовлетворительно"),
    "band":         ("Браслет",     "Удовлетворительно"),
    "gamepad":      ("Геймпад",     "Удовлетворительно"),
    "controller":   ("Геймпад",     "Удовлетворительно"),
    "jbl":          ("Наушники",    "Удовлетворительно"),
    "sony":         ("Аудио",       "Удовлетворительно"),
    "bose":         ("Аудио",       "Удовлетворительно"),
    "jabra":        ("Гарнитура",   "Удовлетворительно"),
    "logitech":     ("Периферия",   "Удовлетворительно"),
    "moondrop":     ("Наушники",    "Удовлетворительно"),
    "melk":         ("Светодиодная лента",    "Удовлетворительно"),
    "tune":         ("Наушники",    "Удовлетворительно"),
    "tws":          ("Наушники",    "Удовлетворительно"),
    "buds":         ("Наушники",    "Удовлетворительно"),
    "airpods":      ("Наушники",    "Удовлетворительно"),
    "freebuds":     ("Наушники",    "Удовлетворительно"),
    "qc":           ("Наушники",    "Удовлетворительно"),
}

COD_MAJOR_MAP = {
    1: ("Компьютер",   "Удовлетворительно"),
    2: ("Телефон",     "Удовлетворительно"),
    3: ("Сеть",        "Удовлетворительно"),
    4: ("Аудио/Видео", "Удовлетворительно"),
    5: ("Периферия",   "Удовлетворительно"),
    6: ("Изображение", "Удовлетворительно"),
    7: ("Носимое",     "Удовлетворительно"),
}

COD_MINOR_AUDIO = {
    1:  "Гарнитура",
    2:  "Громкая связь",
    4:  "Микрофон",
    5:  "Колонка",
    6:  "Наушники",
    7:  "Наушники",
    8:  "Видеокамера",
    9:  "Видеомагнитофон",
    10: "Видеомонитор",
    11: "Видео+Аудио",
    12: "Видеоигры",
}

COD_MINOR_PERIPHERAL = {
    0x10: "Клавиатура",
    0x20: "Мышь",
    0x30: "Клавиатура+Мышь",
}

SYSTEM_FILTER = (
    "avrcp", "bluetooth device", "hands-free profile",
    "headset profile", "bluetooth le", "rfcomm",
    "personal area network", "microsoft bluetooth",
    "audio sink", "remote control", "advanced audio",
)

BT_SECURITY_COLORS = {
    "Безопасно":          (0,   200, 80),
    "Хорошо":             (100, 220, 100),
    "Удовлетворительно":  (255, 200, 0),
    "Небезопасно":        (220, 50,  50),
    "Неизвестно":         (180, 180, 180),
}

BT_SECURITY_ADVICE_BLE = {
    "Безопасно":
        "Устройство имеет рандомизированный MAC и скрытые сервисы. "
        "Минимальный риск идентификации и слежки.",
    "Хорошо":
        "Устройство использует рандомизированный MAC — его нельзя отследить "
        "между сессиями. Есть незначительные признаки раскрытия информации.",
    "Удовлетворительно":
        "Устройство имеет статический MAC-адрес — его можно отследить между "
        "сессиями. Рекомендуется отключать Bluetooth когда устройство не используется.",
    "Небезопасно":
        "Статический MAC и открытое имя — устройство легко идентифицируется. "
        "Рекомендуется отключать Bluetooth когда устройство не используется.",
    "Неизвестно":
        "Недостаточно данных для оценки безопасности.",
}

BT_SECURITY_ADVICE_CLASSIC = {
    "Хорошо":
        "Устройство сопряжено и использует шифрование Bluetooth. "
        "Соединение защищено на уровне протокола.",
    "Удовлетворительно":
        "Устройство использует Classic Bluetooth. Протокол надёжен при сопряжении, "
        "однако статический MAC позволяет отслеживать устройство. "
        "Рекомендуется отключать Bluetooth когда устройство не используется.",
    "Небезопасно":
        "Клавиатура по Classic Bluetooth уязвима к атаке keystroke injection — "
        "злоумышленник может перехватить нажатия клавиш или отправить вредоносные "
        "команды. Рекомендуется использовать проводное подключение или BLE-устройство.",
    "Неизвестно":
        "Недостаточно данных для оценки безопасности.",
}

BT_SECURITY_ADVICE = BT_SECURITY_ADVICE_BLE


#вспомогательные функции

def is_random_mac(mac: str) -> bool:
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False


def detect_device_category(name: str) -> tuple[str, str]:
    name_lower = name.lower()
    for keyword, (category, risk) in DEVICE_TYPE_KEYWORDS.items():
        if keyword in name_lower:
            return category, risk
    return "Неизвестно", "Удовлетворительно"


def detect_category_from_cod(cod: int) -> tuple[str, str]:
    if not cod:
        return "", ""

    major = (cod >> 8) & 0x1F
    minor = (cod >> 2) & 0x3F

    if major == 5:
        for mask, name in COD_MINOR_PERIPHERAL.items():
            if minor & mask:
                risk = "Небезопасно" if "Клавиатура" in name else "Удовлетворительно"
                return name, risk
        return "Периферия", "Удовлетворительно"

    if major == 4:
        audio_type = COD_MINOR_AUDIO.get(minor, "Аудио/Видео")
        return audio_type, "Удовлетворительно"

    if major in COD_MAJOR_MAP:
        return COD_MAJOR_MAP[major]

    return "", ""

def detect_ble_version(service_data: dict, service_uuids: list) -> tuple[str, object]:
    for uuid, (_, version, secure) in KNOWN_SERVICE_DATA.items():
        if uuid in service_data:
            return version, secure
    for uuid in service_uuids:
        if uuid[:8].lower() in ("0000110b", "0000111e", "00001108"):
            return "Classic BT", False
    if service_uuids or service_data:
        return "BLE 4.0+", None
    return "BLE (неизвестно)", None

def get_manufacturer(manufacturer_data: dict) -> str:
    for company_id in manufacturer_data.keys():
        if company_id in KNOWN_MANUFACTURERS:
            return KNOWN_MANUFACTURERS[company_id]
    if manufacturer_data:
        return f"ID: {list(manufacturer_data.keys())[0]}"
    return "—"

def get_protocol_info(service_data: dict) -> str:
    for uuid, (name, _, _) in KNOWN_SERVICE_DATA.items():
        if uuid in service_data:
            return name
    return "—"

def secure_conn_label(secure) -> str:
    if secure is True:
        return "Да"
    if secure is False:
        return "Нет"
    return "Неизвестно"


def assess_ble_security(mac: str, has_name: bool,
                        service_data: dict, service_uuids: list) -> str:
    ble_version, secure = detect_ble_version(service_data, service_uuids)
    if ble_version == "Classic BT":
        return "Небезопасно"
    score = 0
    if is_random_mac(mac):
        score += 2
    else:
        score -= 2
    if secure is True:
        score += 2
    if not service_uuids:
        score += 1
    if has_name:
        score -= 1
    if score >= 4:
        return "Безопасно"
    if score >= 2:
        return "Хорошо"
    if score >= 0:
        return "Удовлетворительно"
    return "Небезопасно"

def assess_classic_security(name: str, cod: int = 0) -> str:
    if cod:
        category, risk = detect_category_from_cod(cod)
        if risk:
            return risk

    _, risk = detect_device_category(name)
    return risk

def rssi_to_percent(rssi: int) -> int:
    if rssi >= -50:
        return 100
    if rssi <= -100:
        return 0
    return int(2 * (rssi + 100))

def scan_classic_bt(active: bool = True) -> list:
    try:
        bthprops = ctypes.windll.LoadLibrary("bthprops.cpl")
        bthprops.BluetoothFindFirstDevice.restype  = ctypes.c_void_p
        bthprops.BluetoothFindNextDevice.restype   = ctypes.c_bool
        bthprops.BluetoothFindDeviceClose.restype  = ctypes.c_bool

        search_params = ctypes.create_string_buffer(40)
        struct.pack_into('I', search_params, 0, 40)
        struct.pack_into('I', search_params, 4, 1)
        struct.pack_into('I', search_params, 8, 1)
        struct.pack_into('I', search_params, 12, 1)
        struct.pack_into('I', search_params, 16, 1)
        struct.pack_into('I', search_params, 20, 1 if active else 0)
        struct.pack_into('B', search_params, 24, 10)

        device_info = ctypes.create_string_buffer(560)
        struct.pack_into('I', device_info, 0, 560)

        handle = bthprops.BluetoothFindFirstDevice(
            ctypes.byref(search_params),
            ctypes.byref(device_info)
        )
        if not handle:
            return []

        devices = []
        while True:
            raw      = device_info.raw
            mac_bytes = raw[8:14]
            mac      = ":".join(f"{b:02X}" for b in reversed(mac_bytes))
            cod      = struct.unpack_from('I', raw, 16)[0]

            name_raw = raw[64:312]
            name     = name_raw.decode('utf-16-le', errors='ignore').rstrip('\x00').strip()
            name     = ''.join(c for c in name if c.isprintable()) or "Неизвестное устройство"

            cod_category, cod_risk = detect_category_from_cod(cod)
            if cod_category:
                category = cod_category
                security = cod_risk
            else:
                category, security = detect_device_category(name)

            major_cod = (cod >> 8) & 0x1F
            cod_desc  = COD_MAJOR_MAP.get(major_cod, ("", ""))[0] if cod else "—"

            devices.append({
                "name":            name,
                "address":         mac,
                "bt_type":         "Classic BT",
                "category":        category,
                "ble_version":     "Classic BT",
                "secure_conn":     "Нет",
                "manufacturer":    "—",
                "protocol":        f"CoD: {cod:#08x}" if cod else "—",
                "services_hidden": "—",
                "rssi":            0,
                "signal":          0,
                "has_name":        name != "Неизвестное устройство",
                "services":        0,
                "random_mac":      False,
                "security":        security,
                "paired":          False,
                "status":          "В эфире",
                "cod":             cod,
                "cod_desc":        cod_desc,
            })

            result = bthprops.BluetoothFindNextDevice(
                ctypes.c_void_p(handle),
                ctypes.byref(device_info)
            )
            if not result:
                break

        bthprops.BluetoothFindDeviceClose(ctypes.c_void_p(handle))
        return devices

    except Exception as e:
        print(f"[classic bt] Ошибка: {e}")
        return []

class BtScanWorker(QThread):
    finished = pyqtSignal(list)
    error    = pyqtSignal(str)
    progress = pyqtSignal(str)

    def run(self):
        all_devices = []

        self.progress.emit("Сканирование Classic Bluetooth (~13 сек)…")
        try:
            classic = scan_classic_bt(active=True)
            all_devices.extend(classic)
            self.progress.emit(
                f"Classic BT: найдено {len(classic)}. Сканирование BLE…"
            )
        except Exception as e:
            print(f"[classic bt] {e}")

        try:
            ble = asyncio.run(self._scan_ble())
            classic_macs = {d["address"].upper() for d in all_devices}
            ble_new = [d for d in ble if d["address"].upper() not in classic_macs]
            all_devices.extend(ble_new)
        except Exception as e:
            self.error.emit(
                f"Ошибка BLE сканирования: {e}\n"
                f"Убедитесь что Bluetooth включён и установлен пакет bleak."
            )

        self.progress.emit(f"Найдено устройств: {len(all_devices)}")
        self.finished.emit(all_devices)

    @staticmethod
    async def _scan_ble() -> list:
        results = []
        devices = await BleakScanner.discover(timeout=5.0, return_adv=True)

        for addr, (device, adv_data) in devices.items():
            name          = device.name or ""
            has_name      = bool(name)
            rssi          = adv_data.rssi if adv_data.rssi else -99
            service_uuids = adv_data.service_uuids or []
            mfr_data      = adv_data.manufacturer_data or {}
            svc_data      = {str(k): v for k, v in (adv_data.service_data or {}).items()}
            ble_ver, secure = detect_ble_version(svc_data, service_uuids)
            category, _   = detect_device_category(name)
            security      = assess_ble_security(addr, has_name, svc_data, service_uuids)

            results.append({
                "name":            name or "Неизвестное устройство",
                "address":         addr,
                "bt_type":         "BLE",
                "category":        category,
                "ble_version":     ble_ver,
                "secure_conn":     secure_conn_label(secure),
                "manufacturer":    get_manufacturer(mfr_data),
                "protocol":        get_protocol_info(svc_data),
                "services_hidden": "Да" if not service_uuids else "Нет",
                "rssi":            rssi,
                "signal":          rssi_to_percent(rssi),
                "has_name":        has_name,
                "services":        len(service_uuids),
                "random_mac":      is_random_mac(addr),
                "security":        security,
                "paired":          False,
                "status":          "В эфире",
                "cod":             0,
                "cod_desc":        "—",
            })

        results.sort(key=lambda d: d["rssi"], reverse=True)
        return results

class PairedBtWorker(QThread):
    finished = pyqtSignal(list)
    error    = pyqtSignal(str)
    progress = pyqtSignal(str)

    def run(self):
        self.progress.emit("Получение сопряжённых устройств…")
        try:
            devices = get_paired_devices()
            self.progress.emit(f"Найдено сопряжённых устройств: {len(devices)}")
            self.finished.emit(devices)
        except Exception as e:
            self.error.emit(f"Ошибка: {e}")


def _extract_mac_from_device_id(device_id: str) -> str:
    match = re.search(r"DEV_([0-9A-Fa-f]{12})", device_id)
    if match:
        raw = match.group(1).upper()
        return ":".join(raw[i:i+2] for i in range(0, 12, 2))
    return "—"


def _detect_bt_type_from_device_id(device_id: str) -> str:
    upper = device_id.upper()
    if "BTHLE" in upper:
        return "BLE"
    if "BTHENUM" in upper:
        return "Classic BT"
    return "Неизвестно"


def _is_readable_name(name: str) -> bool:
    non_readable = sum(
        1 for c in name
        if ord(c) > 0x4FF and not (0x0400 <= ord(c) <= 0x04FF)
    )
    return non_readable / max(len(name), 1) < 0.3


def get_paired_devices() -> list:
    try:
        output = subprocess.check_output(
            [
                "powershell", "-Command",
                "Get-PnpDevice -Class Bluetooth "
                "| Select-Object FriendlyName, Status, DeviceID "
                "| ConvertTo-Csv -NoTypeInformation"
            ],
            encoding="utf-8", errors="ignore"
        )

        devices   = []
        seen_macs = set()

        for line in output.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue

            parts = re.split(r'","', line.strip('"'))
            if len(parts) < 3:
                continue

            name      = parts[0].strip('"')
            status    = parts[1].strip('"')
            device_id = parts[2].strip('"')

            if not name:
                continue
            name_lower = name.lower()
            if any(f in name_lower for f in SYSTEM_FILTER):
                continue
            if not _is_readable_name(name):
                continue

            mac = _extract_mac_from_device_id(device_id)
            if mac == "—" or mac in seen_macs:
                continue
            seen_macs.add(mac)

            bt_type     = _detect_bt_type_from_device_id(device_id)
            category, _ = detect_device_category(name)
            is_active   = status == "OK"

            if bt_type == "Classic BT":
                classic_security = assess_classic_security(name)
                if classic_security != "Небезопасно" and is_active:
                    security = "Хорошо"
                else:
                    security = classic_security
                ble_ver = "Classic BT"
                secure  = "Нет"
                random  = False
            elif bt_type == "BLE":
                random   = is_random_mac(mac)
                security = "Хорошо" if random else "Удовлетворительно"
                ble_ver  = "BLE"
                secure   = "Неизвестно"
            else:
                security = "Неизвестно"
                ble_ver  = "—"
                secure   = "—"
                random   = False

            devices.append({
                "name":            name,
                "address":         mac,
                "bt_type":         bt_type,
                "category":        category,
                "ble_version":     ble_ver,
                "secure_conn":     secure,
                "manufacturer":    "—",
                "protocol":        "—",
                "services_hidden": "—",
                "rssi":            0,
                "signal":          0,
                "has_name":        True,
                "services":        0,
                "random_mac":      random,
                "security":        security,
                "paired":          True,
                "status":          "Активно" if is_active else "Неактивно",
                "cod":             0,
                "cod_desc":        "—",
            })

        return devices

    except Exception as e:
        print(f"[bt] Ошибка: {e}")
        return []
