
import subprocess
import tempfile
import os
import time
import ctypes
import ctypes.wintypes
from PyQt6.QtCore import QThread, pyqtSignal


#оценка безопасности

_RULES = [
    (lambda a, e: "WPA3" in a,                                          "Отлично"),
    (lambda a, e: "WPA2" in a and ("AES" in e or "CCMP" in e),         "Хорошо"),
    (lambda a, e: "WPA2" in a and "TKIP" in e,                         "Удовлетворительно"),
    (lambda a, e: "WPA" in a,                                          "Удовлетворительно"),
    (lambda a, e: "WEP" in a,                                          "Слабо"),
    (lambda a, e: "Open" in a or "Открыть" in a or "Открытая" in a,   "Небезопасно"),
]

SECURITY_COLORS = {
    "Отлично":            (0,   200, 80),
    "Хорошо":             (100, 220, 100),
    "Удовлетворительно":  (255, 200, 0),
    "Слабо":              (255, 140, 0),
    "Небезопасно":        (220, 50,  50),
    "Неизвестно":         (180, 180, 180),
}

SECURITY_ADVICE = {
    "Отлично":            "Сеть использует WPA3 - современный стандарт безопасности.",
    "Хорошо":             "Сеть защищена WPA2 + AES. Рекомендуется убедиться в сложности пароля.",
    "Удовлетворительно":  "WPA2+TKIP или WPA устарели. Рекомендуется перевести точку доступа на WPA2+AES.",
    "Слабо":              "WEP взламывается за несколько минут. Смените протокол шифрования немедленно.",
    "Небезопасно":        "Открытая сеть! Весь трафик передаётся в открытом виде. Не используйте без VPN.",
    "Неизвестно":         "Не удалось определить уровень безопасности. Используйте с осторожностью.",
}


def assess_security(auth: str, encryption: str) -> str:
    for rule, level in _RULES:
        if rule(auth, encryption):
            return level
    return "Неизвестно"


def is_safe_to_connect(security_level: str) -> bool:
    return security_level in ("Хорошо", "Отлично", "Удовлетворительно")


def is_open_network(auth: str) -> bool:
    return "Open" in auth or "Открыть" in auth or "Открытая" in auth


#принудительное сканирование через Windows WLAN API

def _trigger_wlan_scan():
    try:
        wlanapi = ctypes.windll.LoadLibrary("wlanapi.dll")
        handle      = ctypes.wintypes.HANDLE()
        nego_ver    = ctypes.wintypes.DWORD()
        ret = wlanapi.WlanOpenHandle(2, None, ctypes.byref(nego_ver), ctypes.byref(handle))
        if ret != 0:
            return
        iface_list_ptr = ctypes.c_void_p()
        ret = wlanapi.WlanEnumInterfaces(handle, None, ctypes.byref(iface_list_ptr))
        if ret != 0 or not iface_list_ptr:
            wlanapi.WlanCloseHandle(handle, None)
            return
        num_ifaces = ctypes.cast(iface_list_ptr, ctypes.POINTER(ctypes.c_ulong))[0]
        guid_offset = 8
        iface_size  = 532
        for i in range(num_ifaces):
            guid_ptr = ctypes.c_void_p(iface_list_ptr.value + guid_offset + i * iface_size)
            wlanapi.WlanScan(handle, guid_ptr, None, None, None)
        wlanapi.WlanFreeMemory(iface_list_ptr)
        wlanapi.WlanCloseHandle(handle, None)
    except Exception:
        pass

#поток сканирования

class ScanWorker(QThread):
    finished = pyqtSignal(list)
    error    = pyqtSignal(str)
    progress = pyqtSignal(str)

    def run(self):
        self.progress.emit("Запрос сканирования эфира…")
        try:
            _trigger_wlan_scan()
            time.sleep(3)
            self.progress.emit("Получение списка сетей…")
            raw = subprocess.check_output(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
            )
            try:
                output = raw.decode("utf-8")
            except UnicodeDecodeError:
                output = raw.decode("cp866", errors="ignore")
            networks = self._parse(output)
            self.progress.emit(f"Найдено сетей: {len(networks)}")
            self.finished.emit(networks)
        except FileNotFoundError:
            self.error.emit("Команда netsh не найдена. Приложение работает только на Windows.")
        except subprocess.CalledProcessError as e:
            self.error.emit(f"Ошибка netsh (код {e.returncode}): {e.output}")
        except Exception as e:
            self.error.emit(f"Неожиданная ошибка: {e}")

    @staticmethod
    def _parse(output: str) -> list:
        networks = []
        current  = {}

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            if ":" in line:
                parts = line.split(":", 1)
                key   = parts[0].strip()
                value = parts[1].strip() if len(parts) > 1 else ""
            else:
                key   = line
                value = ""

            if key.startswith("SSID") and "BSSID" not in key and not key.startswith("SSID :"):
                if current:
                    current["security"] = assess_security(
                        current.get("auth", ""), current.get("encryption", "")
                    )
                    networks.append(current)
                current = {"SSID": value if value else "Hidden Network"}

            elif key in ("Проверка подлинности", "Authentication"):
                current["auth"] = value

            elif key in ("Шифрование", "Encryption"):
                current["encryption"] = value

            elif key in ("Сигнал", "Signal"):
                try:
                    current["signal"] = int(value.replace("%", "").strip())
                except ValueError:
                    current["signal"] = 0

            elif key in ("Тип радио", "Radio type"):
                current["radio"] = value

            elif key in ("Канал", "Channel"):
                current["channel"] = value

        if current:
            current["security"] = assess_security(
                current.get("auth", ""), current.get("encryption", "")
            )
            networks.append(current)

        return networks


#подключение к сети

def _build_profile_xml(ssid: str, auth: str, encryption: str, password: str) -> str:
    if "WPA3" in auth:
        auth_tag        = "WPA3SAE"
        cipher_tag      = "AES"
        key_block = f"""
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{password}</keyMaterial>
            </sharedKey>"""
    elif "WPA2" in auth:
        auth_tag   = "WPA2PSK"
        cipher_tag = "AES" if ("AES" in encryption or "CCMP" in encryption) else "TKIP"
        key_block  = f"""
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{password}</keyMaterial>
            </sharedKey>"""
    elif "WPA" in auth:
        auth_tag   = "WPAPSK"
        cipher_tag = "TKIP"
        key_block  = f"""
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{password}</keyMaterial>
            </sharedKey>"""
    elif "WEP" in auth:
        auth_tag   = "open"
        cipher_tag = "WEP"
        key_block  = f"""
            <sharedKey>
                <keyType>networkKey</keyType>
                <protected>false</protected>
                <keyMaterial>{password}</keyMaterial>
            </sharedKey>"""
    else:
        auth_tag   = "open"
        cipher_tag = "none"
        key_block  = ""

    return f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{ssid}</name>
    <SSIDConfig>
        <SSID>
            <name>{ssid}</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>{auth_tag}</authentication>
                <encryption>{cipher_tag}</encryption>
                <useOneX>false</useOneX>
            </authEncryption>{key_block}
        </security>
    </MSM>
</WLANProfile>"""


def connect_to_network(ssid: str, auth: str, encryption: str,
                       password: str = "") -> tuple[bool, str]:
    tmp_path = None
    try:
        xml = _build_profile_xml(ssid, auth, encryption, password)

        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".xml", encoding="utf-8", delete=False
        )
        tmp.write(xml)
        tmp.close()
        tmp_path = tmp.name

        result = subprocess.run(
            ["netsh", "wlan", "add", "profile", f"filename={tmp_path}"],
            capture_output=True, encoding="cp866", errors="ignore"
        )

        #если WPA3 не поддерживается адаптером - fallback на WPA2
        if result.returncode != 0 and "WPA3" in auth:
            xml_fallback = _build_profile_xml(ssid, "WPA2", encryption, password)
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(xml_fallback)
            result = subprocess.run(
                ["netsh", "wlan", "add", "profile", f"filename={tmp_path}"],
                capture_output=True, encoding="cp866", errors="ignore"
            )

        if result.returncode != 0:
            return False, f"Не удалось создать профиль:\n{result.stdout or result.stderr}"

        result = subprocess.run(
            ["netsh", "wlan", "connect", f"name={ssid}"],
            capture_output=True, errors="ignore"
        )
        if result.returncode != 0:
            return False, f"Ошибка подключения:\n{result.stdout or result.stderr}"

        for attempt in range(10):
            time.sleep(1)
            try:
                raw = subprocess.check_output(["netsh", "wlan", "show", "interfaces"])
                try:
                    status = raw.decode("utf-8")
                except UnicodeDecodeError:
                    status = raw.decode("cp866", errors="ignore")

                state = ""
                current_ssid = ""
                for line in status.splitlines():
                    line = line.strip()
                    if ":" not in line:
                        continue
                    key, _, val = line.partition(":")
                    key = key.strip()
                    val = val.strip()
                    if key in ("Состояние", "State"):
                        state = val
                    if key == "SSID":
                        current_ssid = val

                if "Проверка подлинности не удалась" in status or "Authentication failed" in status:
                    return False, "Неверный пароль."

                if state in ("Подключено", "Connected") and current_ssid == ssid:
                    return True, f"Подключение к «{ssid}» выполнено успешно."

            except Exception:
                pass

        return False, "Время ожидания истекло. Проверьте пароль и попробуйте снова."


    except Exception as e:
        return False, f"Сбой: {e}"

    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
