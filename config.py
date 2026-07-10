

import os
import hashlib
from dotenv import load_dotenv

load_dotenv()

#праметры подключения к БД
DB_PARAMS = {
    "dbname":   os.getenv("DB_NAME",     "wifi_security"),
    "user":     os.getenv("DB_USER",     "postgres"),
    "password": os.getenv("DB_PASSWORD", ""),
    "host":     os.getenv("DB_HOST",     "localhost"),
    "port":     os.getenv("DB_PORT",     "5432"),
}


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def check_password(plain: str, hashed: str) -> bool:
    return hash_password(plain) == hashed
