#!/usr/bin/env bash
# verify_waf.sh - Verificación del stack Nginx + ModSecurity v3 + CRS v4.
#
# Uso: bash scripts/verify_waf.sh  (sin sudo)
set -uo pipefail

PROXY_BASE_URL="http://127.0.0.1:8080"
BENIGN_URL="${PROXY_BASE_URL}/dvwa/"
SQLI_URL="${PROXY_BASE_URL}/dvwa/?test=%27%20OR%201=1--"
AUDIT_LOG="/var/log/nginx/modsec_audit.log"
VPATCH_RULES="/etc/nginx/modsec/vpatch_rules.conf"
NGINX_BIN="/usr/sbin/nginx"

PASS=0
FAIL=0

ok() {
    printf '[PASS] %s\n' "$1"
    PASS=$((PASS + 1))
}

ko() {
    printf '[FAIL] %s\n' "$1"
    FAIL=$((FAIL + 1))
}

http_code() {
    curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null || echo "000"
}

echo "=== Verificación WAF zap-modsec-vpatch ==="
echo

echo "==> 1. Petición benigna: ${BENIGN_URL}"
BENIGN_CODE="$(http_code "${BENIGN_URL}")"
if [[ "${BENIGN_CODE}" == "200" || "${BENIGN_CODE}" == "302" ]]; then
    ok "Petición benigna permitida (HTTP ${BENIGN_CODE})."
else
    ko "Petición benigna inesperada: HTTP ${BENIGN_CODE} (esperado 200 o 302)."
fi

echo "==> 2. Petición SQLi: ${SQLI_URL}"
SQLI_CODE="$(http_code "${SQLI_URL}")"
if [[ "${SQLI_CODE}" == "403" ]]; then
    ok "SQLi bloqueada por CRS v4 (HTTP 403)."
else
    ko "SQLi NO bloqueada: HTTP ${SQLI_CODE} (esperado 403)."
fi

echo "==> 3. Audit log de ModSecurity: ${AUDIT_LOG}"
if [[ ! -e "${AUDIT_LOG}" ]]; then
    ko "El audit log no existe."
elif [[ ! -r "${AUDIT_LOG}" ]]; then
    ko "El audit log existe pero no es legible por $(id -un)."
elif grep -q '"transaction"' "${AUDIT_LOG}"; then
    ok "Audit log legible y con registros JSON."
else
    ko "Audit log legible pero sin registros JSON ('transaction')."
fi

echo "==> 4. Escritura de reglas virtuales: ${VPATCH_RULES}"
if [[ ! -e "${VPATCH_RULES}" ]]; then
    ko "No existe ${VPATCH_RULES}."
elif [[ ! -w "${VPATCH_RULES}" ]]; then
    ko "El usuario $(id -un) no puede escribir ${VPATCH_RULES}."
else
    ok "El usuario $(id -un) puede escribir ${VPATCH_RULES}."
fi

echo "==> 5. Sudo sin contraseña para nginx -t"
NGINX_T_OUT="$(mktemp)"
if sudo -n "${NGINX_BIN}" -t >"${NGINX_T_OUT}" 2>&1; then
    ok "sudo -n ${NGINX_BIN} -t funciona sin contraseña."
else
    ko "sudo -n ${NGINX_BIN} -t falló o pidió contraseña."
    sed 's/^/       /' "${NGINX_T_OUT}"
fi
rm -f "${NGINX_T_OUT}"

echo
echo "Resultado: ${PASS} OK, ${FAIL} fallo(s)."
[[ "${FAIL}" -eq 0 ]]
