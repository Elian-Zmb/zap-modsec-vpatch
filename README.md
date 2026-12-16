# zap-modsec-vpatch

Motor **determinista** de parcheo virtual para **ModSecurity v3** y **OWASP CRS v4**
a partir de reportes de **OWASP ZAP**. No usa IA ni ML: toda decisión se deriva de
plantillas fijas y de hashes reproducibles.

El motor consume un reporte de ZAP (JSON o XML), normaliza los hallazgos, genera
reglas `SecRule` acotadas a una **URL exacta** y a un **parámetro exacto**, las
valida contra tráfico legítimo y payloads de ataque, y solo entonces las activa
en el WAF. Si la verificación falla, restaura automáticamente el estado anterior.
OWASP CRS no se modifica: las reglas propias conviven con él.

> **Alcance soportado**
>
> | CWE | Vulnerabilidad | Plantilla |
> | --- | --- | --- |
> | `CWE-89` | SQL Injection | `templates/cwe_89_sqli.conf.j2` |
> | `CWE-79` | Cross-Site Scripting (reflejado y almacenado) | `templates/cwe_79_xss.conf.j2` |
>
> Cualquier otro CWE se filtra durante la ingesta.
>
> **Importante:** un parche virtual es una **mitigación temporal en el WAF**
> mientras se corrige el código fuente. No sustituye la remediación de la
> aplicación.

---

## Tabla de contenidos

1. [Arquitectura y roles de red](#1-arquitectura-y-roles-de-red)
2. [Requisitos e instalación reproducible](#2-requisitos-e-instalación-reproducible)
3. [Estructura del repositorio](#3-estructura-del-repositorio)
4. [Simulación completa desde cero](#4-simulación-completa-desde-cero)
5. [Pruebas automatizadas](#5-pruebas-automatizadas)
6. [Solución de problemas frecuentes](#6-solución-de-problemas-frecuentes)
7. [Límites y buenas prácticas](#7-límites-y-buenas-prácticas)

---

## 1. Arquitectura y roles de red

La simulación usa **tres piezas** que deben estar en redes alcanzables entre sí:

| Componente | Rol | Dirección |
| --- | --- | --- |
| **DVWA** en OWASP BWA 1.2 | Aplicación vulnerable (VM / Guest) | `http://192.168.56.103/dvwa/` |
| **Nginx + ModSecurity v3 + CRS v4** | WAF / proxy inverso (Host / WSL 2) | `http://127.0.0.1:8080` |
| **zap-modsec-vpatch** | Motor CLI + interfaz web FastAPI | `http://127.0.0.1:8000` |

```text
┌───────────────────────────── Host / WSL 2 (Ubuntu 22.04) ─────────────────────────────┐
│                                                                                        │
│   Motor zap-modsec-vpatch                         WAF / Proxy inverso                  │
│   ┌───────────────────────────────┐               ┌──────────────────────────────────┐  │
│   │ CLI:  vpatch <comando>        │               │ Nginx                            │  │
│   │ UI:   http://127.0.0.1:8000   │   HTTP        │ + ModSecurity v3 (libmodsecurity3)│  │
│   │                               │──────────────▶│ + OWASP CRS v4 (PL1)             │  │
│   │ M1 → M2 → M3 → M4 → M5        │  M3/M4 vía    │ http://127.0.0.1:8080            │  │
│   │                               │  proxy        │                                  │  │
│   │                               │               │ Include:                         │  │
│   │                               │               │  /etc/nginx/modsec/main.conf     │  │
│   └───────────────┬───────────────┘               └────────────────┬─────────────────┘  │
│                   │                                                │ proxy_pass          │
│         escribe reglas / lee audit log                             │                     │
│                   ▼                                                ▼                     │
│   /etc/nginx/modsec/vpatch_rules.conf                 ┌──────────────────────────────┐   │
│   /var/log/nginx/modsec_audit.log                     │ VM / Guest: OWASP BWA        │   │
│                                                       │ DVWA      admin/admin        │   │
│   M1 (confirmación) ──────────────── HTTP directo ───▶│ http://192.168.56.103/dvwa/  │   │
│                                                       └──────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Flujo M1–M5

```text
 Reporte ZAP (JSON/XML)
         │
         ▼
 ┌──────────────┐   ┌───────────────┐   ┌───────────────┐   ┌───────────────┐   ┌───────────────┐
 │ M1 Ingesta   │──▶│ M2 Generador  │──▶│ M3 Validador  │──▶│ M4 Activador  │──▶│ M5 Reportero  │
 │ + confirmar  │   │ determinista  │   │ modo detección│   │ modo bloqueo  │   │ estado/retiro │
 └──────────────┘   └───────────────┘   └───────────────┘   └───────────────┘   └───────────────┘
         │                  │                   │                   │                   │
   hallazgos          SecRule Jinja2      approved/rejected    active/reverted     patch_state.json
   normalizados       (URL + param)       contra benigno       + rollback          report.json
```

### 1.2 Responsabilidad de cada módulo

| Módulo | Archivo | Qué hace |
| --- | --- | --- |
| **M1** Ingesta y confirmación | `src/vpatch/m1_ingest.py` | Parsea reportes ZAP JSON/XML, filtra `CWE-89`/`CWE-79`, consolida por método, ruta, parámetro y CWE, calcula un `finding_id` determinista y, opcionalmente, reproduce cada hallazgo contra DVWA **sin pasar por el WAF**. |
| **M2** Generador | `src/vpatch/m2_generator.py` | Renderiza las plantillas Jinja2 y calcula un `rule_id` determinista dentro de `10000–19999`. Ancla la regla con `REQUEST_FILENAME @streq <ruta>` y un `chain` sobre `ARGS:<param>`, aplicando transformaciones como `t:urlDecodeUni`, `t:htmlEntityDecode`, `t:jsDecode`, `t:cssDecode` y `t:lowercase`. |
| **M3** Validador | `src/vpatch/m3_validator.py` | Carga las reglas en modo **detección** (`pass,log,auditlog`), envía tráfico benigno del dataset y sondas de ataque, y lee el audit log JSON. Aprueba solo si la regla se disparó y no hubo falsos positivos. Siempre restaura el archivo de reglas previo. |
| **M4** Activador | `src/vpatch/m4_activator.py` | Activa únicamente reglas aprobadas en modo **bloqueo** (`deny,status:403,log,auditlog`). Verifica que al menos una sonda reciba `403` y que ninguna petición benigna sea bloqueada. Si algo falla, hace *rollback* del archivo y marca el parche como `reverted`. |
| **M5** Reportero | `src/vpatch/m5_reporter.py` | Persiste el estado en JSON con escritura atómica, versiona los parches, genera el reporte de estado y registra el retiro. |

Módulos de soporte:

| Archivo | Responsabilidad |
| --- | --- |
| `src/vpatch/config.py` | Endpoints, credenciales de laboratorio y rutas del stack WAF. |
| `src/vpatch/models.py` | Modelos Pydantic: hallazgo, regla, validación, estado y parche. |
| `src/vpatch/waf_adapter.py` | Aplica reglas con `nginx -t` + reload seguros, lee el audit log y extrae `ruleId`. |
| `src/vpatch/pipeline.py` | Orquestador único `M1 → M2 → M3 → M4 → M5`. |
| `src/vpatch/trigger_api.py` | API FastAPI y sirve la interfaz web. |
| `templates/ui.html` | UI sin frameworks: subir/seleccionar reporte, aplicar y retirar. |
| `src/vpatch/cli.py` | Comandos `vpatch`: `ingest`, `generate`, `validate`, `activate`, `retire`, `status`, `apply`, `serve`. |

### 1.3 Orden de carga en ModSecurity

`scripts/setup_waf.sh` genera `/etc/nginx/modsec/main.conf` con este orden:

```apache
Include /etc/nginx/modsec/modsecurity.conf
Include /etc/nginx/modsec/coreruleset/crs-setup.conf
Include /etc/nginx/modsec/vpatch_rules.conf
Include /etc/nginx/modsec/coreruleset/rules/*.conf
```

Las reglas propias se cargan **antes** del conjunto de reglas de CRS para que
queden registradas y convivan con él sin editar ni duplicar CRS.

---

## 2. Requisitos e instalación reproducible

### 2.1 Entorno probado

| Requisito | Versión / valor probado |
| --- | --- |
| Host | WSL 2 con Ubuntu 22.04 LTS |
| Python | 3.10.12 (mínimo `>=3.10`) |
| WAF | Nginx + conector ModSecurity v3 (`libmodsecurity3`) |
| CRS | OWASP CRS v4 (paranoia level 1) |
| Escáner | OWASP ZAP 2.17.1 |
| Aplicación | VM OWASP BWA 1.2 con DVWA (`admin` / `admin`, seguridad `low`) |
| Red | VM con IP `192.168.56.103` accesible desde WSL |

DVWA usa credenciales de laboratorio; no reutilices esta configuración fuera de
un entorno aislado.

### 2.2 Clonar e instalar el motor

```bash
# 1. Entra al proyecto en WSL (ajusta la ruta si tu copia está en otro lugar).
cd /home/lian/projects/zap-modsec-vpatch

# 2. Crea el entorno virtual e instala el paquete en modo editable.
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -e .

# 3. Comprueba que la CLI responde.
.venv/bin/vpatch --help

# 4. Ejecuta la suite de pruebas.
.venv/bin/pytest -v
```

Resultado esperado de la suite (estado actual del repositorio):

```text
collected 53 items

tests/test_m1_ingest.py ......                                           [ 11%]
tests/test_m2_generator.py ........                                      [ 26%]
tests/test_m3_validator.py ...........                                   [ 47%]
tests/test_m4_m5.py ..........                                           [ 66%]
tests/test_phase5.py ................                                    [ 96%]
tests/test_smoke.py ..                                                   [100%]

======================== 53 passed, 2 warnings in 0.92s ========================
```

Los 2 warnings son deprecaciones internas de FastAPI/Starlette sobre `httpx` y
OpenTelemetry; no afectan la ejecución.

### 2.3 Preparar el WAF

El script es idempotente, requiere `sudo`, conexión a internet y compila el
módulo `ngx_http_modsecurity_module.so` si no existe.

```bash
sudo bash scripts/setup_waf.sh
bash scripts/verify_waf.sh
```

El script:

1. Instala Nginx, `libmodsecurity3`, dependencias de compilación y Python
   (`python3-venv`, `python3-pip`).
2. Detecta la versión exacta de Nginx para compilar el módulo compatible.
3. Descarga y compila `ngx_http_modsecurity_module.so` si aún no existe.
4. Configura `modsecurity.conf` con `SecRuleEngine On` y audit log JSON (tipo serial).
5. Descarga OWASP CRS v4 y crea `crs-setup.conf`.
6. Crea `/etc/nginx/modsec/vpatch_rules.conf` y `main.conf` con el orden indicado.
7. Crea el virtual host `127.0.0.1:8080` con `proxy_pass` a `192.168.56.103`.
8. Ajusta dueño y permisos del audit log (`usuario:www-data`, `0660`) y del
   archivo de reglas (`usuario:grupo`, `0664`).
9. Instala un sudoers acotado **solo** a `nginx -t` y `nginx -s reload`, valida
   la configuración y arranca o recarga Nginx.

### 2.4 Permisos necesarios

| Recurso | Permiso | Cómo comprobarlo |
| --- | --- | --- |
| `/etc/nginx/modsec/vpatch_rules.conf` | Lectura y escritura por tu usuario (el motor lo reescribe) | `test -w /etc/nginx/modsec/vpatch_rules.conf && echo OK` |
| `/var/log/nginx/modsec_audit.log` | Lectura por tu usuario (M3/M4 leen el JSON) | `test -r /var/log/nginx/modsec_audit.log && echo OK` |
| `nginx -t` / `nginx -s reload` | `sudo -n` sin contraseña | `sudo -n /usr/sbin/nginx -t` |

Si algún permiso falla, vuelve a ejecutar `sudo bash scripts/setup_waf.sh`
(no borra configuraciones existentes).

### 2.5 Comprobaciones de conectividad

```bash
# DVWA directo desde WSL (debe responder 200)
curl -s -o /dev/null -w 'DVWA directo: %{http_code}\n' \
  http://192.168.56.103/dvwa/login.php

# DVWA a través del WAF (debe responder 200)
curl -s -o /dev/null -w 'WAF proxy:   %{http_code}\n' \
  http://127.0.0.1:8080/dvwa/login.php
```

`scripts/verify_waf.sh` además comprueba que CRS bloquea un SQLi genérico, que
el audit log es legible y que el usuario puede escribir las reglas virtuales.

---

## 3. Estructura del repositorio

```text
zap-modsec-vpatch/
├── README.md
├── pyproject.toml
├── .gitignore
├── scripts/
│   ├── setup_waf.sh              # instalación idempotente del stack WAF
│   └── verify_waf.sh             # verificación sin sudo del WAF
├── src/vpatch/
│   ├── __init__.py
│   ├── config.py                 # endpoints, credenciales y rutas
│   ├── models.py                 # modelos Pydantic y cálculo de finding_id
│   ├── m1_ingest.py              # M1: ingesta + confirmación en DVWA
│   ├── m2_generator.py           # M2: generación determinista (Jinja2)
│   ├── m3_validator.py           # M3: validación detección / falsos positivos
│   ├── m4_activator.py           # M4: activación bloqueo + rollback + retiro
│   ├── m5_reporter.py            # M5: estado, versionado y reportes
│   ├── pipeline.py               # orquestador M1 → M5
│   ├── waf_adapter.py            # Nginx/ModSecurity: reglas, reload, audit log
│   ├── cli.py                    # CLI `vpatch`
│   └── trigger_api.py            # API FastAPI
├── templates/
│   ├── cwe_89_sqli.conf.j2
│   ├── cwe_79_xss.conf.j2
│   └── ui.html                   # interfaz web (HTML/CSS/JS sin frameworks)
├── data/
│   ├── zap_reports/
│   │   ├── simulacion_01.json            # descubrimiento contra DVWA directo
│   │   └── Simulacion_Reescaneo.json     # reescaneo contra el WAF (sin hallazgos)
│   ├── benign_traffic/
│   │   └── dvwa_benign.json              # tráfico legítimo reproducible
│   └── state/                            # generado en ejecución (.gitignore)
│       └── patch_state.json
└── tests/
    ├── fixtures/
    │   ├── zap_report.json
    │   └── zap_report.xml
    ├── test_m1_ingest.py
    ├── test_m2_generator.py
    ├── test_m3_validator.py
    ├── test_m4_m5.py
    ├── test_phase5.py
    └── test_smoke.py
```

| Ruta | Contenido |
| --- | --- |
| `data/zap_reports/` | Reportes ZAP de entrada (`.json`/`.xml`). La UI también guarda aquí los archivos que se suben. |
| `data/benign_traffic/dvwa_benign.json` | Peticiones legítimas para M3/M4: 5 valores para SQLi (`id`), 4 para XSS reflejado (`name`) y 4 casos POST para XSS almacenado. |
| `data/state/` | `patch_state.json` con el ciclo de vida de cada parche. Se ignora en Git. |
| `tests/fixtures/` | Reportes ZAP mínimos para las pruebas de parsing. |

Los hallazgos `POST` sobre `/dvwa/vulnerabilities/xss_s/` (XSS almacenado) están
soportados: al construir las sondas de M1/M3/M4 el motor completa los campos
fijos del formulario (`txtName`, `mtxMessage` y `btnSign=Sign Guestbook`) y el
dataset benigno aporta los `cases` POST para comprobar que no hay falsos
positivos.

### 3.1 Determinismo de IDs

```text
finding_id = primeros 12 hex de SHA-256("MÉTODO|ruta|parámetro|cwe")
rule_id    = 10000 + (int(finding_id, 16) mod 10000)    → rango 10000–19999
```

La misma entrada produce siempre la misma regla. Si dos `finding_id` calculan el
mismo `rule_id`, M2 resuelve la colisión incrementando el ID dentro del rango.

---

## 4. Simulación completa desde cero

Sigue los pasos en orden. Todos los comandos asumen:

```bash
cd /home/lian/projects/zap-modsec-vpatch
```

### Paso 0 — Reiniciar el estado a cero

```bash
# 1. Borra el estado persistido del motor (no borra reportes ni dataset).
rm -f data/state/*.json

# 2. Vacía las reglas virtuales (el archivo es del usuario que ejecutó setup).
truncate -s 0 /etc/nginx/modsec/vpatch_rules.conf

# 3. Vacía el audit log de ModSecurity.
sudo truncate -s 0 /var/log/nginx/modsec_audit.log

# 4. Valida y recarga Nginx (reabre logs y aplica el archivo vacío).
sudo /usr/sbin/nginx -t
sudo /usr/sbin/nginx -s reload
```

Si `truncate` del archivo de reglas falla por permisos, usa
`sudo truncate -s 0 /etc/nginx/modsec/vpatch_rules.conf`.

### Paso 1 — Sesión 1 de ZAP: descubrimiento contra DVWA directo

**¿Por qué directo a `192.168.56.103`?** Porque el escaneo de descubrimiento
debe ver la aplicación **sin ningún filtro**. Si se escaneara a través del WAF,
CRS podría bloquear los ataques y ZAP no reportaría las vulnerabilidades reales.
Este escaneo produce la **línea base**.

1. Abre DVWA directo: `http://192.168.56.103/dvwa/login.php`.
2. Inicia sesión con `admin` / `admin` y entra en **DVWA Security** para fijar
   el nivel en **low**.
3. Registra dos peticiones benignas para que ZAP descubra los parámetros
   (navega con ZAP como proxy o usa **Manual Request Editor**):
   - SQLi: `http://192.168.56.103/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit`
   - XSS reflejado: `http://192.168.56.103/dvwa/vulnerabilities/xss_r/?name=Juan`
4. En ZAP, ve al **Historial**, selecciona el sitio/ambas peticiones, clic
   derecho → **Attack** → **Active Scan…** y **desmarca la casilla «Recurse»**
   (no recorrer) para escanear solo lo seleccionado.
5. Abre la **política del escaneo** (Policy) y comprueba en **Inyección** que la
   regla **Cross Site Scripting (Reflected)** (`pluginid 40012`) **no esté en
   `OFF`**. Usa **Umbral (Threshold) `Bajo`** y **Fuerza (Strength) `Medio`**.
   La detección de SQLi corresponde a `pluginid 40018`, también debe estar activa.
6. Espera a que termine el escaneo. Deben aparecer alertas de SQL Injection y
   XSS reflejado.
7. Exporta el reporte: **Report** → **Traditional JSON Report** y guárdalo como
   `data/zap_reports/simulacion_01.json`.

El repositorio incluye ese resultado. Sus dos hallazgos son:

| Reporte | `finding_id` | CWE | Método y ruta | Parámetro | `rule_id` |
| --- | --- | --- | --- | --- | --- |
| `simulacion_01.json` | `347d29833b68` | 89 | `GET /dvwa/vulnerabilities/sqli/` | `id` | **12632** |
| `simulacion_01.json` | `aa74edfbbe3a` | 79 | `GET /dvwa/vulnerabilities/xss_r/` | `name` | **16682** |

> También se aceptan reportes XML. El motor detecta el formato por el contenido,
> no solo por la extensión.

### Paso 2 — Aplicar los parches virtuales

#### Opción A — Interfaz web

```bash
.venv/bin/vpatch serve --host 127.0.0.1 --port 8000
```

Abre `http://127.0.0.1:8000` y:

1. Arriba, **sube** un reporte `.json`/`.xml` o **selecciona** uno ya presente en
   `data/zap_reports/`.
2. Deja marcada la opción **«Confirmar en DVWA (M1)»** (activada por defecto).
3. Pulsa **«Aplicar parche»**. La UI ejecuta M1→M5 y muestra el resumen.
4. La tabla **Estado de parches** lista `rule_id`, CWE, método, ruta, parámetro,
   versión, estado y detalle.
5. Para retirar un parche `active`, pulsa **«Retirar parche»**: el primer clic lo
   arma («¿Confirmar retiro?») y el segundo confirma. La tabla se recarga sola.

La UI usa estos endpoints:

| Método | Ruta | Descripción |
| --- | --- | --- |
| `GET` | `/` | Interfaz HTML |
| `GET` | `/api/status` | Reporte de estado (M5) |
| `GET` | `/api/reports` | Lista de reportes `.json`/`.xml` disponibles |
| `POST` | `/api/apply` | Campos `report_file` (subida) o `report_name` (existente) y `confirm` (`true`/`false`) |
| `POST` | `/api/retire/{finding_id}` | Retira un parche y devuelve el registro actualizado (`200`); `404` si no existe, `422` ante error de validación y `500` si falla la aplicación de reglas |

#### Opción B — CLI

```bash
# Flujo completo con confirmación en DVWA (recomendado)
.venv/bin/vpatch apply data/zap_reports/simulacion_01.json

# Omitir la confirmación de M1 (útil si DVWA no está disponible)
.venv/bin/vpatch apply data/zap_reports/simulacion_01.json --no-confirm

# Rutas explícitas de dataset benigno y estado
.venv/bin/vpatch apply data/zap_reports/simulacion_01.json \
  --benign data/benign_traffic/dvwa_benign.json \
  --state data/state/patch_state.json

# Consultar el estado persistido y escribir un reporte
.venv/bin/vpatch status \
  --state data/state/patch_state.json \
  --out data/state/report.json
```

Salida esperada de una corrida limpia con dos hallazgos:

```text
Reporte: data/zap_reports/simulacion_01.json
Hallazgos ingeridos: 2 | Confirmados: 2 | Descartados: 0
Reglas generadas (detección): 2
Validación M3: aprobadas=2 rechazadas=0
Parches M4: activos=2 rechazados=0 revertidos=0
Estado M5: total=2 active=2 rejected=0 reverted=0 retired=0
  - 12632 347d29833b68 active v1 GET /dvwa/vulnerabilities/sqli/ param=id
    Activada y verificada: al menos una sonda de ataque fue bloqueada con HTTP 403 y 5 peticiones benignas sin bloqueo.
  - 16682 aa74edfbbe3a active v1 GET /dvwa/vulnerabilities/xss_r/ param=name
    Activada y verificada: al menos una sonda de ataque fue bloqueada con HTTP 403 y 4 peticiones benignas sin bloqueo.
Estado persistido: data/state/patch_state.json
```

`vpatch apply` devuelve código `0` si no hubo reversiones y `1` si algún parche
quedó `reverted`. Las versiones aumentan cuando la regla cambia o cuando un
parche que no estaba activo se reactiva.

#### Reglas generadas

Tras la activación, `/etc/nginx/modsec/vpatch_rules.conf` contiene:

```apache
SecRule REQUEST_FILENAME "@streq /dvwa/vulnerabilities/sqli/" "id:12632,phase:2,deny,status:403,log,auditlog,t:none,msg:'VPATCH CWE-89 SQLi en /dvwa/vulnerabilities/sqli/ (id)',tag:'vpatch',tag:'CWE-89',ver:'vpatch/1',chain"
SecRule ARGS:id "@detectSQLi" "t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase"

SecRule REQUEST_FILENAME "@streq /dvwa/vulnerabilities/xss_r/" "id:16682,phase:2,deny,status:403,log,auditlog,t:none,msg:'VPATCH CWE-79 XSS en /dvwa/vulnerabilities/xss_r/ (name)',tag:'vpatch',tag:'CWE-79',ver:'vpatch/1',chain"
SecRule ARGS:name "@detectXSS" "t:none,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:lowercase"
```

Cómo leerlas:

- `REQUEST_FILENAME @streq …`: la regla solo aplica a esa ruta exacta.
- `chain` + `ARGS:<param>`: solo inspecciona el parámetro afectado.
- `deny,status:403`: modo bloqueo de M4. En M3 se usa `pass,log,auditlog`.
- `@detectSQLi` / `@detectXSS`: operadores nativos de ModSecurity.
- Las transformaciones normalizan codificaciones antes de detectar, de modo que
  `%27`, entidades HTML o mayúsculas no evaden la regla.

### Paso 3 — Verificación y Sesión 2 de ZAP contra el WAF

**¿Por qué reescanear a través de `127.0.0.1:8080`?** Porque ahora se quiere
comprobar la **mitigación**: el WAF debe bloquear los ataques y dejar pasar el
tráfico legítimo. El escaneo directo anterior ya no sirve para esta comprobación.

#### 3.1 Comprobación manual en navegador

1. Inicia sesión **a través del WAF**: `http://127.0.0.1:8080/dvwa/login.php`
   con `admin` / `admin`, seguridad `low`.
2. Tráfico legítimo (debe devolver **HTTP 200**):
   - `http://127.0.0.1:8080/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit`
   - `http://127.0.0.1:8080/dvwa/vulnerabilities/xss_r/?name=Juan`
3. Ataques (deben devolver **HTTP 403 Forbidden**):
   - `http://127.0.0.1:8080/dvwa/vulnerabilities/sqli/?id=%27+OR+%271%27%3D%271&Submit=Submit`
   - `http://127.0.0.1:8080/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E`

#### 3.2 Comprobación por `curl`

```bash
BASE=http://127.0.0.1:8080

curl -s -o /dev/null -w 'SQLi ataque: %{http_code}\n' --get \
  --data-urlencode "id=' OR '1'='1" \
  --data-urlencode "Submit=Submit" \
  "$BASE/dvwa/vulnerabilities/sqli/"

curl -s -o /dev/null -w 'XSS ataque:  %{http_code}\n' --get \
  --data-urlencode 'name=<script>alert(1)</script>' \
  "$BASE/dvwa/vulnerabilities/xss_r/"

curl -s -o /dev/null -w 'Benigno SQLi: %{http_code}\n' \
  "$BASE/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit"
```

Resultado esperado de los ataques: `403` y `403`. La petición benigna devuelve
`200` si hay una sesión válida de DVWA a través del WAF; sin sesión devuelve
`302` hacia `login.php`: **no es un bloqueo del WAF**, es la redirección normal
de DVWA.

#### 3.3 Comprobación del audit log

```bash
grep -o '"ruleId":"1[0-9][0-9][0-9][0-9]"' /var/log/nginx/modsec_audit.log | sort | uniq -c
```

Deben aparecer, entre otros, los IDs `12632` y `16682`. El formato del audit
log es JSON por línea y el motor extrae `transaction.messages[].details.ruleId`.

#### 3.4 Reescaneo en una sesión limpia de ZAP

1. En ZAP, abre una **sesión nueva**: `Ctrl + N` (o **File → New Session**).
   Esto evita mezclar las alertas del sitio `192.168.56.103` con las del sitio
   `127.0.0.1:8080`.
2. Inicia sesión en DVWA **a través del WAF**:
   `http://127.0.0.1:8080/dvwa/login.php` (`admin`/`admin`, seguridad `low`).
3. Registra las mismas peticiones benignas, pero apuntando al proxy:
   - `http://127.0.0.1:8080/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit`
   - `http://127.0.0.1:8080/dvwa/vulnerabilities/xss_r/?name=Juan`
4. Lanza un **Active Scan** sobre el sitio `http://127.0.0.1:8080/dvwa/`, sin
   **Recurse** y con la misma política (XSS Reflected `40012` habilitado,
   Umbral `Bajo`, Fuerza `Medio`).
5. Exporta como **Traditional JSON Report** a
   `data/zap_reports/Simulacion_Reescaneo.json`.

Resultado esperado: **no aparecen alertas de SQLi ni de XSS reflejado**. El
reporte incluido en el repositorio refleja ese estado limpio (0 hallazgos
`CWE-89`/`CWE-79`).

> Si en el reescaneo siguen apareciendo alertas de `192.168.56.103`, estás en la
> sesión antigua. Abre una sesión nueva con `Ctrl + N` o filtra por sitio al
> exportar.

### Paso 4 — Ciclo de vida: retirar el parche

Cuando el código fuente ya está corregido, el parche virtual debe retirarse para
no mantener una regla que podría enmascarar regresiones.

**Desde la web:** en la tabla de estado, pulsa **«Retirar parche»** y confirma el
segundo clic.

**Desde la CLI:**

```bash
.venv/bin/vpatch retire 347d29833b68 \
  --state data/state/patch_state.json \
  --reason "SQLi corregida en el código fuente"
```

El retiro reconstruye `/etc/nginx/modsec/vpatch_rules.conf` solo con los parches
que sigan `active`, recarga Nginx y deja el registro en estado `retired`. Puedes
verificar:

```bash
.venv/bin/vpatch status --state data/state/patch_state.json
grep -c 'id:12632' /etc/nginx/modsec/vpatch_rules.conf   # debe ser 0
```

Estados posibles de un parche:

| Estado | Significado |
| --- | --- |
| `active` | Regla en modo bloqueo, aplicada y verificada en el WAF. |
| `rejected` | M3 no la aprobó (no disparó o generó falsos positivos); no se activa. |
| `reverted` | Se intentó activar pero la verificación falló; se restauró el estado previo. |
| `retired` | Se retiró tras corregir el código; la regla ya no se carga. |

---

## 5. Pruebas automatizadas

```bash
cd /home/lian/projects/zap-modsec-vpatch
.venv/bin/pytest -v
```

Estado actual: **53 pruebas, todas en verde** (0.9 s aproximados). No requieren
Nginx real ni DVWA: usan mocks y `fastapi.testclient.TestClient`.

| Archivo | Pruebas | Cobertura |
| --- | --- | --- |
| `tests/test_m1_ingest.py` | 6 | Parsing JSON/XML, consolidación, detección de formato por contenido, confirmación SQLi/XSS/descartados y formulario POST de `xss_s`. |
| `tests/test_m2_generator.py` | 8 | Determinismo byte a byte, anclaje a ruta/parámetro, operadores y transformaciones, modos detección/bloqueo, rango y colisiones de ID, escape de comillas. |
| `tests/test_m3_validator.py` | 11 | Lectura del audit log por offset, aprobación/rechazo, reintentos de lectura, modo detección forzado, restauración de reglas ante fallos y sonda POST de `xss_s`. |
| `tests/test_m4_m5.py` | 10 | Activación, rollback por ataque no bloqueado o benigno bloqueado, rechazo sin activación, retiro, retiro de registros heredados con IDs fuera de rango, versionado, reporte de estado, escritura atómica y activación POST de `xss_s`. |
| `tests/test_phase5.py` | 16 | Sondas canónicas, login DVWA (fallo y cookies `security` duplicadas), pipeline M1→M5 completo con mocks, UI y endpoints FastAPI, incluyendo los códigos `404`, `422` y `500` de `/api/retire`. |
| `tests/test_smoke.py` | 2 | Versión del paquete y todos los módulos importables. |

Las pruebas del pipeline simulan M1–M4; la suite **no modifica** el WAF, ni el
estado real, ni el audit log del sistema.

---

## 6. Solución de problemas frecuentes

| Síntoma | Causa probable y solución |
| --- | --- |
| **ZAP no detecta XSS en `xss_r/`** | Falta la petición semilla `?name=Juan` antes del escaneo; la sesión caducó (`302` a `login.php`); o la regla **Cross Site Scripting (Reflected)** (`40012`) está en `OFF`. Inicia sesión de nuevo, fija seguridad `low`, envía `name=Juan` y revisa la política (Umbral `Bajo`, Fuerza `Medio`). |
| **En el reescaneo siguen apareciendo alertas antiguas** | Estás usando la misma sesión de ZAP: las alertas pertenecen a `192.168.56.103`. Abre una sesión nueva (`Ctrl + N`) y escanea `http://127.0.0.1:8080/dvwa/`, o filtra por sitio al exportar. |
| **`nginx -t` / `nginx -s reload` piden contraseña o fallan** | El sudoers acotado no está instalado. Reejecuta `sudo bash scripts/setup_waf.sh` y comprueba `sudo -n /usr/sbin/nginx -t`. |
| **M3 no puede leer el audit log o las reglas** | Revisa permisos: `test -r /var/log/nginx/modsec_audit.log` y `test -w /etc/nginx/modsec/vpatch_rules.conf`. El setup ajusta ambos (`user:www-data 0660` y `user:group 0664`). |
| **M3 rechaza con «el ataque no disparó la regla»** | `nginx -s reload` es asíncrono y ModSecurity vuelca el audit log con retraso. El motor ya espera 1.0 s tras el reload y reintenta la lectura hasta 3 veces (0.2 s). Si persiste, comprueba que `vpatch_rules.conf` está incluido, que `SecRuleEngine` está en `On` y que la ruta/parámetro coinciden exactamente. |
| **La comilla simple aislada (`'`) no dispara `@detectSQLi`** | `@detectSQLi` usa `libinjection`, que puede no clasificar una comilla sola como SQLi. M3 complementa el ataque de ZAP con sondas canónicas (`' OR '1'='1`, `1' UNION SELECT 1,2--`); M4 acepta el parche si **cualquiera** de las sondas devuelve `403`. No es un fallo del motor. |
| **`vpatch apply` termina con código 1** | Algún parche quedó `reverted`. Consulta el detalle en la salida o con `vpatch status`; revisa login a DVWA, conectividad al proxy y el audit log. |
| **M1 descarta todos los hallazgos** | DVWA no responde, credenciales incorrectas, sesión caducada o el parámetro no se ejecuta sin `Submit=Submit`. Revisa `confirmation_detail` en el JSON de M1. Para continuar sin DVWA usa `--no-confirm`. |
| **El puerto 8000 está ocupado** | Arranca la UI en otro puerto: `.venv/bin/vpatch serve --port 8001`. |
| **El WAF no bloquea después de activar** | Verifica `nginx -t`, que el reload se aplicó, que la regla está en `vpatch_rules.conf` y que `modsecurity on` está activo en el virtual host. |

---

## 7. Límites y buenas prácticas

- **Mitigación temporal:** el parche virtual protege la URL y el parámetro
  exactos; si la aplicación cambia de ruta o de nombre de parámetro, la regla
  deja de aplicar. Corrige siempre el código fuente.
- **Superficie acotada:** M1 solo procesa `CWE-89` y `CWE-79`. Otros hallazgos de
  ZAP se ignoran deliberadamente.
- **Sin IA/ML:** los `finding_id` y `rule_id` son hashes deterministas; las
  reglas se renderizan desde plantillas versionadas.
- **CRS intacto:** el motor no edita las reglas de OWASP CRS; solo añade su
  archivo antes de la carga del conjunto CRS.
- **Estado fuera de Git:** `data/state/*.json` está en `.gitignore`. Los
  reportes y el dataset benigno sí forman parte del repositorio.
- **Configuración:** los endpoints (`192.168.56.103`, `127.0.0.1:8080`) y las
  rutas del WAF viven en `src/vpatch/config.py`. Si tu laboratorio usa otras IP o
  puertos, actualízalos ahí antes de ejecutar.
- **Laboratorio aislado:** las credenciales `admin`/`admin` y la seguridad `low`
  son las de DVWA en OWASP BWA; no las uses en entornos reales.
