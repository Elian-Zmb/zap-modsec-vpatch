"""Configuración global del motor.

Rutas por defecto del entorno WAF (Nginx + ModSecurity v3 + OWASP CRS v4)
preparado por ``scripts/setup_waf.sh``. Los valores podrán sobrescribirse
mediante variables de entorno en fases posteriores.
"""

from pathlib import Path

# Endpoints
TARGET_BASE_URL = "http://192.168.56.103"
PROXY_BASE_URL = "http://127.0.0.1:8080"

# Credenciales por defecto de DVWA en OWASP BWA 1.2
DVWA_USERNAME = "admin"
DVWA_PASSWORD = "admin"

# Rutas del stack WAF
VPATCH_RULES_PATH = Path("/etc/nginx/modsec/vpatch_rules.conf")
MODSEC_AUDIT_LOG_PATH = Path("/var/log/nginx/modsec_audit.log")
NGINX_BIN = Path("/usr/sbin/nginx")

# Rutas de apoyo
MODSEC_DIR = Path("/etc/nginx/modsec")
MODSEC_MAIN_CONF = MODSEC_DIR / "main.conf"
CRS_DIR = MODSEC_DIR / "coreruleset"
NGINX_CONF = Path("/etc/nginx/nginx.conf")
NGINX_SITE_AVAILABLE = Path("/etc/nginx/sites-available/vpatch-dvwa")
NGINX_SITE_ENABLED = Path("/etc/nginx/sites-enabled/vpatch-dvwa")

__all__ = [
    "TARGET_BASE_URL",
    "PROXY_BASE_URL",
    "DVWA_USERNAME",
    "DVWA_PASSWORD",
    "VPATCH_RULES_PATH",
    "MODSEC_AUDIT_LOG_PATH",
    "NGINX_BIN",
    "MODSEC_DIR",
    "MODSEC_MAIN_CONF",
    "CRS_DIR",
    "NGINX_CONF",
    "NGINX_SITE_AVAILABLE",
    "NGINX_SITE_ENABLED",
]
