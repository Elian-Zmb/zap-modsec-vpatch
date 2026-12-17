#!/usr/bin/env bash
# setup_waf.sh - Instalación y configuración idempotente del stack
# Nginx + ModSecurity v3 + OWASP CRS v4 para zap-modsec-vpatch.
#
# Uso: sudo bash scripts/setup_waf.sh
#
# Este script NO forma parte del motor Python. Prepara el WAF que el motor
# utilizará en fases posteriores.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: este script debe ejecutarse con sudo: sudo bash scripts/setup_waf.sh" >&2
    exit 1
fi

REAL_USER="${SUDO_USER:-${USER}}"
REAL_GROUP="$(id -gn "${REAL_USER}" 2>/dev/null || echo "${REAL_USER}")"
if ! id "${REAL_USER}" >/dev/null 2>&1; then
    echo "ERROR: no se pudo resolver el usuario real '${REAL_USER}'." >&2
    exit 1
fi

NGINX_BIN="/usr/sbin/nginx"
MODSEC_DIR="/etc/nginx/modsec"
CRS_DIR="${MODSEC_DIR}/coreruleset"
MODULE_PATH="/usr/lib/nginx/modules/ngx_http_modsecurity_module.so"
BUILD_DIR="/tmp/waf_build"
AUDIT_LOG="/var/log/nginx/modsec_audit.log"
VPATCH_RULES="${MODSEC_DIR}/vpatch_rules.conf"

MODSECURITY_RAW="https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3/master"
MODSEC_NGINX_REPO="https://github.com/owasp-modsecurity/ModSecurity-nginx.git"
CRS_REPO="https://github.com/coreruleset/coreruleset.git"

# ---------------------------------------------------------------------------
# 1. Dependencias del sistema
# ---------------------------------------------------------------------------
echo "==> [1/9] Instalando dependencias apt..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
    nginx \
    libmodsecurity3 \
    libmodsecurity-dev \
    git \
    curl \
    build-essential \
    libpcre3-dev \
    zlib1g-dev \
    libssl-dev \
    python3-venv \
    python3-pip

# ---------------------------------------------------------------------------
# 2. Versión exacta de Nginx
# ---------------------------------------------------------------------------
echo "==> [2/9] Detectando versión de Nginx..."
NGINX_VERSION="$("${NGINX_BIN}" -v 2>&1 | sed -n 's#.*nginx/\([0-9][0-9.]*\).*#\1#p')"
if [[ -z "${NGINX_VERSION}" ]]; then
    echo "ERROR: no se pudo detectar la versión de Nginx." >&2
    exit 1
fi
echo "    Nginx detectado: ${NGINX_VERSION}"

# ---------------------------------------------------------------------------
# 3. Módulo dinámico ngx_http_modsecurity_module.so
# ---------------------------------------------------------------------------
echo "==> [3/9] Asegurando módulo dinámico de ModSecurity para Nginx..."
if [[ ! -f "${MODULE_PATH}" ]]; then
    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"

    rm -rf "nginx-${NGINX_VERSION}" "ModSecurity-nginx" "nginx-${NGINX_VERSION}.tar.gz"
    curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
        -o "nginx-${NGINX_VERSION}.tar.gz"
    tar -xzf "nginx-${NGINX_VERSION}.tar.gz"

    git clone --depth 1 "${MODSEC_NGINX_REPO}" "ModSecurity-nginx"

    cd "nginx-${NGINX_VERSION}"
    ./configure --with-compat --add-dynamic-module=../ModSecurity-nginx
    make -j"$(nproc)" modules

    install -D -m 0644 "objs/ngx_http_modsecurity_module.so" "${MODULE_PATH}"
    echo "    Módulo instalado en ${MODULE_PATH}"
else
    echo "    Módulo ya presente: ${MODULE_PATH}"
fi

# ---------------------------------------------------------------------------
# 4. Configuración base de ModSecurity v3
# ---------------------------------------------------------------------------
echo "==> [4/9] Preparando configuración base de ModSecurity..."
mkdir -p "${MODSEC_DIR}"

if [[ ! -f "${MODSEC_DIR}/modsecurity.conf" ]]; then
    curl -fsSL "${MODSECURITY_RAW}/modsecurity.conf-recommended" \
        -o "${MODSEC_DIR}/modsecurity.conf"
fi
if [[ ! -f "${MODSEC_DIR}/unicode.mapping" ]]; then
    curl -fsSL "${MODSECURITY_RAW}/unicode.mapping" \
        -o "${MODSEC_DIR}/unicode.mapping"
fi

# Sustituye (de forma idempotente) una directiva, eliminando variantes
# activas o comentadas antes de añadir el valor deseado.
set_directive() {
    local key="$1"
    local value="$2"
    local file="$3"
    sed -i -E "/^[[:space:]]*#?[[:space:]]*${key}([[:space:]]|$)/d" "${file}"
    printf '%s %s\n' "${key}" "${value}" >>"${file}"
}

MODSEC_CONF="${MODSEC_DIR}/modsecurity.conf"
set_directive "SecRuleEngine" "On" "${MODSEC_CONF}"
set_directive "SecAuditEngine" "RelevantOnly" "${MODSEC_CONF}"
set_directive "SecAuditLogFormat" "JSON" "${MODSEC_CONF}"
set_directive "SecAuditLogType" "Serial" "${MODSEC_CONF}"
set_directive "SecAuditLog" "${AUDIT_LOG}" "${MODSEC_CONF}"
set_directive "SecAuditLogParts" "ABIJDEFHZ" "${MODSEC_CONF}"

# Ruta absoluta al mapping para que no dependa del cwd de Nginx.
sed -i -E '/^[[:space:]]*#?[[:space:]]*SecUnicodeMapFile([[:space:]]|$)/d' "${MODSEC_CONF}"
printf 'SecUnicodeMapFile %s/unicode.mapping 20127\n' "${MODSEC_DIR}" >>"${MODSEC_CONF}"

# ---------------------------------------------------------------------------
# 5. OWASP CRS v4
# ---------------------------------------------------------------------------
echo "==> [5/9] Instalando OWASP CRS v4..."
if [[ -z "${CRS_VERSION:-}" ]]; then
    CRS_VERSION="$(git ls-remote --tags --refs "${CRS_REPO}" 'v4.*' 2>/dev/null \
        | awk -F/ '{print $NF}' \
        | grep -E '^v4\.[0-9]+\.[0-9]+$' \
        | sort -V \
        | tail -n1 || true)"
fi
CRS_VERSION="${CRS_VERSION:-v4.0.0}"
echo "    Versión de CRS: ${CRS_VERSION}"

if [[ ! -d "${CRS_DIR}/rules" ]]; then
    rm -rf "${CRS_DIR}.tmp"
    git clone --depth 1 --branch "${CRS_VERSION}" "${CRS_REPO}" "${CRS_DIR}.tmp"
    rm -rf "${CRS_DIR}"
    mv "${CRS_DIR}.tmp" "${CRS_DIR}"
else
    echo "    CRS ya presente en ${CRS_DIR}"
fi

if [[ ! -f "${CRS_DIR}/crs-setup.conf" ]]; then
    cp "${CRS_DIR}/crs-setup.conf.example" "${CRS_DIR}/crs-setup.conf"
fi

# libmodsecurity3 3.0.6 (Ubuntu 22.04) es incompatible con esta regla de CRS.
# Se deshabilita de forma idempotente cambiando la extensión para que el
# Include *.conf de main.conf no la cargue.
MULTIPART_RULE="${CRS_DIR}/rules/REQUEST-922-MULTIPART-ATTACK.conf"
if [[ -f "${MULTIPART_RULE}" ]]; then
    mv -f "${MULTIPART_RULE}" "${MULTIPART_RULE}.disabled"
    echo "    Regla incompatible deshabilitada: REQUEST-922-MULTIPART-ATTACK.conf -> .disabled"
else
    echo "    Regla REQUEST-922-MULTIPART-ATTACK ya deshabilitada o ausente."
fi

# ---------------------------------------------------------------------------
# 6. Reglas virtuales del motor + main.conf
# ---------------------------------------------------------------------------
echo "==> [6/9] Preparando reglas virtuales y main.conf..."
if [[ ! -f "${VPATCH_RULES}" ]]; then
    cat >"${VPATCH_RULES}" <<'EOF'
# Reglas virtuales generadas por zap-modsec-vpatch (M2/M4).
# No editar manualmente: el motor sobrescribe este archivo.
EOF
fi

chown "${REAL_USER}:${REAL_GROUP}" "${VPATCH_RULES}"
chmod 0664 "${VPATCH_RULES}"

cat >"${MODSEC_DIR}/main.conf" <<'EOF'
# main.conf - Orden de carga de ModSecurity + OWASP CRS v4 + reglas vpatch.
# Generado por scripts/setup_waf.sh
Include /etc/nginx/modsec/modsecurity.conf
Include /etc/nginx/modsec/coreruleset/crs-setup.conf
Include /etc/nginx/modsec/vpatch_rules.conf
Include /etc/nginx/modsec/coreruleset/rules/*.conf
EOF

# ---------------------------------------------------------------------------
# 7. Nginx: load_module + virtual host 127.0.0.1:8080
# ---------------------------------------------------------------------------
echo "==> [7/9] Configurando Nginx..."
if ! grep -Rqs 'ngx_http_modsecurity_module.so' \
    /etc/nginx/nginx.conf /etc/nginx/modules-enabled 2>/dev/null; then
    sed -i '1i load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;' \
        /etc/nginx/nginx.conf
fi

cat >"/etc/nginx/sites-available/vpatch-dvwa" <<'EOF'
server {
    listen 127.0.0.1:8080;
    server_name _;

    access_log /var/log/nginx/vpatch_access.log;
    error_log  /var/log/nginx/vpatch_error.log;

    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsec/main.conf;

    location / {
        proxy_pass http://192.168.56.103;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
EOF

ln -sfn "/etc/nginx/sites-available/vpatch-dvwa" \
    "/etc/nginx/sites-enabled/vpatch-dvwa"
rm -f "/etc/nginx/sites-enabled/default"

# El log de auditoría debe poder escribirlo www-data y leerlo el usuario real.
install -d -m 0755 /var/log/nginx
touch "${AUDIT_LOG}"
if getent group www-data >/dev/null 2>&1; then
    chown "${REAL_USER}:www-data" "${AUDIT_LOG}"
    chmod 0660 "${AUDIT_LOG}"
else
    chown "${REAL_USER}:${REAL_GROUP}" "${AUDIT_LOG}"
    chmod 0640 "${AUDIT_LOG}"
fi

# ---------------------------------------------------------------------------
# 8. Sudoers acotado: solo nginx -t y nginx -s reload
# ---------------------------------------------------------------------------
echo "==> [8/9] Configurando sudoers para ${REAL_USER}..."
SUDOERS_FILE="/etc/sudoers.d/vpatch-nginx"
SUDOERS_TMP="$(mktemp)"
cat >"${SUDOERS_TMP}" <<EOF
${REAL_USER} ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/sbin/nginx -s reload
EOF
chmod 0440 "${SUDOERS_TMP}"
if ! visudo -cf "${SUDOERS_TMP}" >/dev/null; then
    rm -f "${SUDOERS_TMP}"
    echo "ERROR: sintaxis inválida en ${SUDOERS_FILE}." >&2
    exit 1
fi
install -m 0440 -o root -g root "${SUDOERS_TMP}" "${SUDOERS_FILE}"
rm -f "${SUDOERS_TMP}"

# ---------------------------------------------------------------------------
# 9. Validación y arranque/recarga (WSL sin systemd)
# ---------------------------------------------------------------------------
echo "==> [9/9] Validando configuración y arrancando Nginx..."
"${NGINX_BIN}" -t

if pgrep -x nginx >/dev/null 2>&1; then
    "${NGINX_BIN}" -s reload
    echo "    Nginx recargado."
else
    "${NGINX_BIN}"
    echo "    Nginx arrancado."
fi

echo
echo "Setup completado."
echo "  - Proxy WAF:      http://127.0.0.1:8080"
echo "  - Backend DVWA:   http://192.168.56.103"
echo "  - Reglas vpatch:  ${VPATCH_RULES} (${REAL_USER}:${REAL_GROUP}, 664)"
echo "  - Audit log:      ${AUDIT_LOG} (${REAL_USER}, legible por el usuario)"
echo "  - Verificación:   bash scripts/verify_waf.sh"
