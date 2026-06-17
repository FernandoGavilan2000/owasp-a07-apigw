"""Logica de negocio del banco, COMPARTIDA por las dos versiones del lab.
Aqui no se toma ninguna decision de seguridad: solo datos, helpers de JWT,
validacion de credenciales y armado de respuestas. La diferencia vulnerable vs
secure vive enteramente en app_vulnerable.py / app_secure.py."""
import base64
import hashlib
import hmac
import json
import os
import time

SECRET = os.environ["JWT_SECRET"].encode()

# "Base de datos" del banco, hardcodeada a proposito para el lab.
# (En un caso real las credenciales irian en un IdP/hash + store seguro; tenerlas
#  aqui es ademas un anti-patron clasico: CWE-798 Hard-coded Credentials.)
USERS = {
    "alice":  {"password": "alice123",  "role": "user"},
    "bob":    {"password": "bob123",    "role": "user"},
    "carla":  {"password": "carla123",  "role": "user"},
    "diego":  {"password": "diego123",  "role": "user"},
    "elena":  {"password": "elena123",  "role": "user"},
    "felipe": {"password": "felipe123", "role": "user"},
    "gloria": {"password": "gloria123", "role": "user"},
    "hugo":   {"password": "hugo123",   "role": "user"},
    "ines":   {"password": "ines123",   "role": "user"},
    "javier": {"password": "javier123", "role": "user"},
    "root":   {"password": "S3cr3t-R00t!", "role": "admin"},
}

# Cuenta de cada cliente. Un usuario normal solo puede ver la suya.
ACCOUNTS = {
    "alice":  {"nro_cuenta": "191-2845017-0-23", "tipo": "Ahorro",     "saldo_disponible": 1500.00,    "saldo_contable": 1500.00,    "fecha_apertura": "2019-03-12", "nro_movimientos": 142},
    "bob":    {"nro_cuenta": "191-7733120-0-08", "tipo": "Plazo Fijo", "saldo_disponible": 98230.50,   "saldo_contable": 98230.50,   "fecha_apertura": "2017-08-01", "nro_movimientos": 27},
    "carla":  {"nro_cuenta": "191-5512987-0-44", "tipo": "CTS",        "saldo_disponible": 12450.75,   "saldo_contable": 13000.00,   "fecha_apertura": "2020-01-15", "nro_movimientos": 36},
    "diego":  {"nro_cuenta": "191-3390145-0-11", "tipo": "Ahorro",     "saldo_disponible": 8765.20,    "saldo_contable": 8765.20,    "fecha_apertura": "2021-06-30", "nro_movimientos": 215},
    "elena":  {"nro_cuenta": "191-6678451-0-19", "tipo": "Plazo Fijo", "saldo_disponible": 250000.00,  "saldo_contable": 250000.00,  "fecha_apertura": "2016-11-22", "nro_movimientos": 9},
    "felipe": {"nro_cuenta": "191-8841239-0-05", "tipo": "CTS",        "saldo_disponible": 4320.00,    "saldo_contable": 4500.00,    "fecha_apertura": "2022-02-14", "nro_movimientos": 18},
    "gloria": {"nro_cuenta": "191-1129963-0-37", "tipo": "Ahorro",     "saldo_disponible": 560.40,     "saldo_contable": 560.40,     "fecha_apertura": "2023-09-05", "nro_movimientos": 73},
    "hugo":   {"nro_cuenta": "191-9954702-0-62", "tipo": "Plazo Fijo", "saldo_disponible": 1200000.00, "saldo_contable": 1200000.00, "fecha_apertura": "2015-04-18", "nro_movimientos": 5},
    "ines":   {"nro_cuenta": "191-4407318-0-29", "tipo": "CTS",        "saldo_disponible": 23890.10,   "saldo_contable": 24100.00,   "fecha_apertura": "2018-12-03", "nro_movimientos": 51},
    "javier": {"nro_cuenta": "191-2218874-0-90", "tipo": "Ahorro",     "saldo_disponible": 4200000.00, "saldo_contable": 4200000.00, "fecha_apertura": "2014-07-09", "nro_movimientos": 312},
}


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(message: str) -> str:
    return b64url(hmac.new(SECRET, message.encode(), hashlib.sha256).digest())


def bearer(headers) -> str:
    raw = headers.get("Authorization", "")
    return raw.replace("Bearer ", "").replace("bearer ", "").strip()


def validate_credentials(username: str, password: str):
    """Devuelve el usuario si las credenciales son validas, o None.
    Comparacion en tiempo constante."""
    user = USERS.get(username)
    if user is None or not hmac.compare_digest(user["password"], password):
        return None
    return user


def issue_token(username: str, role: str) -> str:
    """Emite un JWT HS256 firmado con el rol REAL del usuario."""
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = b64url(json.dumps({
        "sub": username,
        "role": role,
        "exp": int(time.time()) + 3600,
    }).encode())
    return f"{header}.{payload}.{sign(header + '.' + payload)}"


def accounts_for(role: str, sub: str):
    """Arma la respuesta de /accounts segun el rol. (body, status_code)."""
    if role == "admin":
        return {
            "vista": "ADMIN",
            "mensaje": "Acceso a TODAS las cuentas",
            "cuentas": [{"titular": u, **acc} for u, acc in ACCOUNTS.items()],
        }, 200

    cuenta = ACCOUNTS.get(sub)
    if cuenta is None:
        return {"message": "Cuenta no encontrada"}, 404
    return {
        "vista": "USUARIO",
        "mensaje": "Solo tu propia cuenta",
        "titular": sub,
        **cuenta,
    }, 200
