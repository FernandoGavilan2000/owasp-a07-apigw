"""VERSION VULNERABLE (A07:2025 - Authentication Failures).

Dos fallos a proposito:
  1) JWT sin verificar: decodifica los claims y confia ciegamente. Cualquiera
     fabrica un token (incluso "alg":"none") con role=admin y escala privilegios.
       CWE-287 Improper Authentication / CWE-345 Insufficient Verification
  2) /login sin proteccion: ni rate limit, ni bloqueo, ni auditoria -> la fuerza
     bruta es libre y no queda registro de los intentos.

Comparar este archivo con app_secure.py: el diff ES la historia de seguridad.
"""
import json

from flask import Flask, request, jsonify
from apig_wsgi import make_lambda_handler

import bank

app = Flask(__name__)


def authenticate(token: str) -> dict:
    # Decodifica el payload SIN verificar la firma. <-- la linea culpable.
    payload = token.split(".")[1]
    return json.loads(bank.b64url_decode(payload))


@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")

    user = bank.validate_credentials(username, password)
    if user is None:
        # Sin contador, sin bloqueo y sin log: fuerza bruta sin freno.
        return jsonify({"message": "Credenciales invalidas"}), 401

    return jsonify({"access_token": bank.issue_token(username, user["role"])})


@app.get("/accounts")
def accounts():
    try:
        claims = authenticate(bank.bearer(request.headers))
    except Exception:
        return jsonify({"message": "Forbidden"}), 403

    body, status = bank.accounts_for(claims.get("role", "user"), claims.get("sub", "?"))
    return jsonify(body), status


# Handler que invoca AWS Lambda (handler = "app_vulnerable.handler").
handler = make_lambda_handler(app)


# Para correr en local:  python app_vulnerable.py
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
