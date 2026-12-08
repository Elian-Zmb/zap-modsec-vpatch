"""Adaptador seguro para interactuar con ModSecurity/Nginx.

Centraliza la lectura del audit log JSON de ModSecurity v3, la validación de
configuración Nginx y la aplicación/reversión de reglas virtuales.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from .config import MODSEC_AUDIT_LOG_PATH, VPATCH_RULES_PATH

NGINX_BIN = "/usr/sbin/nginx"
NGINX_TIMEOUT = 30
# ``nginx -s reload`` es asíncrono: el master reemplaza workers gradualmente.
# Las peticiones inmediatas pueden seguir siendo atendidas por workers viejos
# que aún no cargaron vpatch_rules.conf.
NGINX_RELOAD_SETTLE_SECONDS = 0.5


def get_audit_log_offset(
    log_path: Path = MODSEC_AUDIT_LOG_PATH,
) -> int:
    """Devuelve el tamaño actual del audit log (0 si no existe)."""

    path = Path(log_path)
    if not path.exists():
        return 0
    try:
        return path.stat().st_size
    except OSError:
        return 0


def read_audit_log_since(
    offset: int,
    log_path: Path = MODSEC_AUDIT_LOG_PATH,
) -> tuple[list[dict], int]:
    """Lee y parsea las transacciones JSON nuevas desde ``offset``."""

    path = Path(log_path)
    if not path.exists():
        return [], 0

    start = max(offset, 0)
    try:
        size = path.stat().st_size
        if start > size:
            start = 0

        with path.open("rb") as handle:
            handle.seek(start)
            chunk = handle.read()
    except OSError:
        return [], start

    transactions: list[dict] = []
    for line in chunk.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            transactions.append(parsed)

    return transactions, start + len(chunk)


def extract_triggered_rule_ids(transactions: list[dict]) -> set[int]:
    """Extrae los ruleId disparados en las transacciones del audit log."""

    rule_ids: set[int] = set()

    for transaction in transactions:
        if not isinstance(transaction, dict):
            continue
        tx_data = transaction.get("transaction")
        if not isinstance(tx_data, dict):
            continue
        messages = tx_data.get("messages")
        if not isinstance(messages, list):
            continue

        for message in messages:
            if not isinstance(message, dict):
                continue
            details = message.get("details")
            if not isinstance(details, dict):
                continue
            raw_rule_id = details.get("ruleId")
            try:
                rule_ids.add(int(raw_rule_id))
            except (TypeError, ValueError):
                continue

    return rule_ids


def _run_nginx(arguments: list[str]) -> tuple[bool, str]:
    command = ["sudo", "-n", NGINX_BIN, *arguments]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=NGINX_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)

    output = "\n".join(
        part.strip() for part in (result.stdout, result.stderr) if part.strip()
    )
    if not output:
        output = "OK" if result.returncode == 0 else f"exit code {result.returncode}"
    return result.returncode == 0, output


def test_nginx_config() -> tuple[bool, str]:
    """Ejecuta ``sudo -n /usr/sbin/nginx -t``."""

    return _run_nginx(["-t"])


def reload_nginx() -> tuple[bool, str]:
    """Ejecuta ``sudo -n /usr/sbin/nginx -s reload`` y espera al relevo."""

    ok, output = _run_nginx(["-s", "reload"])
    if ok:
        time.sleep(NGINX_RELOAD_SETTLE_SECONDS)
    return ok, output


def _restore_rules_file(
    rules_path: Path,
    previous_content: str | None,
) -> None:
    if previous_content is None:
        try:
            rules_path.unlink()
        except FileNotFoundError:
            pass
        return
    rules_path.write_text(previous_content, encoding="utf-8")


def apply_rules_safely(
    rules_text: str,
    rules_path: Path = VPATCH_RULES_PATH,
) -> tuple[bool, str]:
    """Aplica reglas con rollback automático ante cualquier fallo."""

    path = Path(rules_path)
    try:
        previous_content = (
            path.read_text(encoding="utf-8") if path.exists() else None
        )
    except OSError as exc:
        return False, f"No se pudo leer {path}: {exc}"

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rules_text, encoding="utf-8")
    except OSError as exc:
        return False, f"No se pudo escribir {path}: {exc}"

    config_ok, config_output = test_nginx_config()
    if not config_ok:
        try:
            _restore_rules_file(path, previous_content)
        except OSError as exc:
            return (
                False,
                f"nginx -t falló: {config_output}; "
                f"también falló la restauración: {exc}",
            )
        return False, f"nginx -t falló: {config_output}"

    reload_ok, reload_output = reload_nginx()
    if not reload_ok:
        try:
            _restore_rules_file(path, previous_content)
        except OSError as exc:
            return (
                False,
                f"reload falló: {reload_output}; "
                f"también falló la restauración: {exc}",
            )

        restore_reload_ok, restore_reload_output = reload_nginx()
        if not restore_reload_ok:
            return (
                False,
                f"reload falló: {reload_output}; la recarga del contenido "
                f"restaurado también falló: {restore_reload_output}",
            )
        return (
            False,
            f"reload falló: {reload_output}; "
            "se restauró y recargó el contenido previo",
        )

    return True, "OK"


__all__ = [
    "get_audit_log_offset",
    "read_audit_log_since",
    "extract_triggered_rule_ids",
    "test_nginx_config",
    "reload_nginx",
    "apply_rules_safely",
]
