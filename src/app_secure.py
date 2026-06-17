"""VERSION CORREGIDA (A07:2025 - Authentication Failures).

Dos controles frente a app_vulnerable.py:
  1) JWT verificado: firma HMAC en tiempo constante, rechazo de alg != HS256
     (incluido "none") y comprobacion de exp antes de confiar en role/sub.
  2) /login endurecido: audita cada intento en CloudWatch y bloquea la cuenta
     tras MAX_FAILS fallos (anti fuerza bruta). El estado vive en DynamoDB.

Comparar este archivo con app_vulnerable.py: el diff ES la historia de seguridad.
"""
import hmac
import json
import logging
import os
import time

from flask import Flask, request, jsonify
from apig_wsgi import make_lambda_handler

import bank

app = Flask(__name__)

# Logger de auditoria: en Lambda escribe directo a CloudWatch Logs.
log = logging.getLogger("auth")
log.setLevel(logging.INFO)

# Anti fuerza bruta. El estado (contador + bloqueo) vive en DynamoDB para que sea
# compartido entre instancias de la Lambda y se auto-limpie con TTL. Un dict en
# memoria NO serviria: cada instancia concurrente tendria su propio contador y el
# bloqueo seria evadible. boto3 ya viene en el runtime Lambda; si no hay tabla
# (p.ej. corriendo en local), el control se desactiva solo.
MAX_FAILS = int(os.environ.get("MAX_FAILS", "5"))
LOCKOUT_SECONDS = int(os.environ.get("LOCKOUT_SECONDS", "300"))
ATTEMPTS_TABLE = os.environ.get("ATTEMPTS_TABLE")
_attempts = None
if ATTEMPTS_TABLE:
    import boto3
    _attempts = boto3.resource("dynamodb").Table(ATTEMPTS_TABLE)


def authenticate(token: str) -> dict:
    header_b64, payload_b64, signature = token.split(".")
    header = json.loads(bank.b64url_decode(header_b64))
    if header.get("alg") != "HS256":                 # mata el ataque alg:none
        raise ValueError("alg no permitido")

    expected = bank.sign(f"{header_b64}.{payload_b64}")
    if not hmac.compare_digest(expected, signature):
        raise ValueError("firma invalida")           # firma invalida -> fuera

    claims = json.loads(bank.b64url_decode(payload_b64))
    if claims.get("exp", 0) < time.time():
        raise ValueError("token expirado")           # token expirado
    return claims


def _is_locked(username: str) -> bool:
    if _attempts is None:
        return False
    item = _attempts.get_item(Key={"username": username}).get("Item")
    return bool(item and item.get("locked_until", 0) > time.time())


def _record_failure(username: str) -> int:
    if _attempts is None:
        return 0
    now = int(time.time())
    # Incremento atomico del contador; TTL para que el item caduque solo.
    res = _attempts.update_item(
        Key={"username": username},
        UpdateExpression="ADD fail_count :one SET #ttl = :ttl",
        ExpressionAttributeNames={"#ttl": "ttl"},
        ExpressionAttributeValues={":one": 1, ":ttl": now + LOCKOUT_SECONDS},
        ReturnValues="UPDATED_NEW",
    )
    fails = int(res["Attributes"]["fail_count"])
    if fails >= MAX_FAILS:
        _attempts.update_item(
            Key={"username": username},
            UpdateExpression="SET locked_until = :lu",
            ExpressionAttributeValues={":lu": now + LOCKOUT_SECONDS},
        )
        log.warning("AUTH LOCKOUT user=%s fails=%s lock=%ss", username, fails, LOCKOUT_SECONDS)
    return fails


def _reset(username: str) -> None:
    if _attempts is not None:
        _attempts.delete_item(Key={"username": username})


@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")
    ip = request.remote_addr

    if _is_locked(username):
        log.warning("AUTH BLOCKED user=%s ip=%s (cuenta bloqueada)", username, ip)
        return jsonify({"message": "Cuenta bloqueada temporalmente"}), 423

    user = bank.validate_credentials(username, password)
    if user is None:
        fails = _record_failure(username)
        log.warning("AUTH FAIL user=%s ip=%s fails=%s/%s", username, ip, fails, MAX_FAILS)
        return jsonify({"message": "Credenciales invalidas"}), 401

    _reset(username)
    log.info("AUTH OK user=%s ip=%s", username, ip)
    return jsonify({"access_token": bank.issue_token(username, user["role"])})


@app.get("/accounts")
def accounts():
    try:
        claims = authenticate(bank.bearer(request.headers))
    except Exception:
        return jsonify({"message": "Forbidden"}), 403

    body, status = bank.accounts_for(claims.get("role", "user"), claims.get("sub", "?"))
    return jsonify(body), status


# Handler que invoca AWS Lambda (handler = "app_secure.handler").
handler = make_lambda_handler(app)


# Para correr en local:  python app_secure.py
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
