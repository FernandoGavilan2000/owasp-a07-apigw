# Lab A07:2025 — Authentication Failures (API Gateway + Lambda + Flask)

Caso práctico **minimalista** de una app
**Flask** desplegada en **Lambda** detrás de **API Gateway (HTTP API)**, todo con
Terraform. La demo se hace con `curl`.

> ⚠️ Lab de pruebas. Se despliega *a propósito* vulnerable. Borra todo al
> terminar con `terraform destroy`.

## El escenario en una frase

Un microservicio bancario en **Flask** lee los claims del JWT en `authenticate()`
**pero no verifica la firma**. Un usuario normal fabrica un token con `role:admin`
y **escala privilegios**: pasa de ver su cuenta a ver todas.

Esto es A07 puro: el sistema *reconoce como legítimo a un usuario que no lo es*.
CWE asociados: **CWE-287** (Improper Authentication) y **CWE-345** (Insufficient
Verification of Data Authenticity).

## Arquitectura

```
curl ─Bearer JWT─►  HTTP API  ─►  Lambda  (app Flask vía apig-wsgi)
                                     │     handler = app_<modo>.handler
                                     ├─ POST /login   emite JWT HS256 (role real)
                                     └─ GET  /accounts ← aquí está la decisión
                                          authenticate()    de confianza
                                          devuelve datos según role
```

Una sola Lambda corre toda la app Flask; API Gateway hace de proxy (ruta
`$default`). El parámetro `authorizer_mode` (`vulnerable` | `secure`) **elige qué
archivo es el handler** de la Lambda — no hay `if` de modo repartidos por el
código: cada versión vive en su propio archivo.

## Qué hay en el código

El código está partido en un módulo común + dos entrypoints. Lo único que cambia
entre `app_vulnerable.py` y `app_secure.py` es la **seguridad**; abrirlos lado a
lado deja ver el "antes/después" sin ruido.

- `src/bank.py` → **lógica de negocio compartida, sin decisiones de seguridad**:
  - `USERS` / `ACCOUNTS`: "base de datos" del banco hardcodeada (credenciales y el
    detalle de cada cuenta: nro de cuenta, saldo disponible, saldo contable, fecha
    de apertura, nro de movimientos y tipo —Ahorro / Plazo Fijo / CTS—). Tenerla en
    el código es a propósito y suma un anti-patrón extra: **CWE-798 Hard-coded
    Credentials**.
  - helpers JWT (`b64url`, `sign`), `validate_credentials()`, `issue_token()` y
    `accounts_for()` (arma la respuesta según el rol).
- `src/app_vulnerable.py` → **versión rota**:
  - `authenticate()`: Base64-decode del payload y confía en los claims **sin
    verificar la firma**. `GET /accounts` queda expuesto a tokens forjados.
  - `POST /login`: valida credenciales pero **sin** rate limit, bloqueo ni
    auditoría → fuerza bruta libre.
- `src/app_secure.py` → **versión corregida**:
  - `authenticate()`: verifica la firma HMAC en tiempo constante, rechaza `alg`
    distinto de `HS256` (incluido `none`) y comprueba `exp`.
  - `POST /login`: audita cada intento y aplica bloqueo anti fuerza bruta (abajo).
  - Ambos exponen `handler = make_lambda_handler(app)` (apig-wsgi adapta Flask al
    evento de Lambda).
- `requirements.txt`: `Flask` + `apig-wsgi`. (`boto3` ya viene en el runtime Lambda.)

### Controles anti fuerza bruta (también A07)

El endpoint `/login` de `app_secure.py` añade dos controles (ausentes en
`app_vulnerable.py`), para demostrar otras dos facetas de A07 (la categoría incluye explícitamente
*"permite ataques de fuerza bruta"* y *"no registra/alerta intentos fallidos"*):

- **Auditoría (logging):** cada intento (`AUTH OK` / `AUTH FAIL` / `AUTH LOCKOUT` /
  `AUTH BLOCKED`) se escribe en **CloudWatch Logs**. En modo `vulnerable` no se
  registra nada.
- **Bloqueo temporal de cuenta:** tras `MAX_FAILS` (def. 5) fallos, la cuenta se
  bloquea `LOCKOUT_SECONDS` (def. 300s) y devuelve `423 Locked` aunque la
  contraseña sea correcta. En modo `vulnerable` los intentos son ilimitados.

El estado (contador de fallos + bloqueo) vive en una **tabla DynamoDB**
(`a07-auth-attempts`) con **TTL** para que los ítems caduquen solos. ¿Por qué no
un `dict` en memoria? Porque la Lambda escala en varias instancias: cada una
tendría su propio contador y el bloqueo sería **evadible** con peticiones
concurrentes. DynamoDB da estado compartido + contadores atómicos (`ADD`) + TTL.
Se ajusta con `-var='max_fails=...'` y `-var='lockout_seconds=...'`.

### Usuarios del lab

10 clientes (rol `user`) + un administrador. Cada cliente tiene una cuenta con
todos los campos descritos arriba.

| Usuario | Contraseña      | Rol   | Tipo        | Saldo disponible |
|---------|-----------------|-------|-------------|------------------|
| alice   | `alice123`      | user  | Ahorro      | 1 500.00         |
| bob     | `bob123`        | user  | Plazo Fijo  | 98 230.50        |
| carla   | `carla123`      | user  | CTS         | 12 450.75        |
| diego   | `diego123`      | user  | Ahorro      | 8 765.20         |
| elena   | `elena123`      | user  | Plazo Fijo  | 250 000.00       |
| felipe  | `felipe123`     | user  | CTS         | 4 320.00         |
| gloria  | `gloria123`     | user  | Ahorro      | 560.40           |
| hugo    | `hugo123`       | user  | Plazo Fijo  | 1 200 000.00     |
| ines    | `ines123`       | user  | CTS         | 23 890.10        |
| javier  | `javier123`     | user  | Ahorro      | 4 200 000.00     |
| root    | `S3cr3t-R00t!`  | admin | —           | (ve todas)       |

Ningún usuario *normal* es admin: la única forma de llegar a `role:admin` sin la
contraseña de `root` es **forjar el token** (eso es justo lo que explota la demo).

## Requisitos

- AWS CLI configurado en una cuenta de pruebas.
- Terraform >= 1.4 y `pip` + **PowerShell** (nativo en Windows) para construir el
  paquete de la Lambda con `build.ps1`.
- `jq` + `openssl` + `curl` para la demo.

## Desplegar

```powershell
.\build.ps1                              # empaqueta la Lambda en lambda_src.zip
terraform init
terraform apply -auto-approve            # arranca en modo 'vulnerable'
```

> `build.ps1` instala Flask + apig-wsgi en `build/` y comprime todo en
> `lambda_src.zip` (necesita `pip` en el PATH). Ejecútalo **antes** del `apply` y
> **cada vez que cambies** `src/` o `requirements.txt`; Terraform solo sube el zip
> ya construido. Cambiar de modo (`authorizer_mode`) **no** requiere reconstruir:
> el zip ya contiene `app_vulnerable.py` y `app_secure.py`.

## Correr la demo

```bash
cd demo && ./demo.sh
```

Verás:
1. `alice` se loguea y `GET /accounts` le devuelve **solo su cuenta**.
2. Con un token forjado (`alg:none`, `role:admin`) `GET /accounts` devuelve **todas las cuentas**.
3. 6 logins con contraseña mala: en `vulnerable` siguen todos abiertos; en `secure`
   la cuenta se bloquea (`423`) y los intentos quedan en CloudWatch.

Luego el "después":

```bash
terraform apply -auto-approve -var='authorizer_mode=secure'
cd demo && ./demo.sh      # token forjado -> 403; fuerza bruta -> 423 Locked
```

Para ver el rastro de auditoría del bloque 3 (modo `secure`):

```bash
aws logs tail /aws/lambda/a07-flask-app --since 5m --filter-pattern AUTH
```

## Limpiar

```bash
terraform destroy -auto-approve
```