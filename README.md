# zap-modsec-vpatch

Motor determinista de parcheo virtual para **ModSecurity v3 + OWASP CRS v4**
a partir de reportes de **OWASP ZAP**.

El motor transforma hallazgos de ZAP en reglas de parcheo virtual reproducibles,
las valida contra tráfico benigno y payloads de prueba, y solo entonces las
activa en el WAF con capacidad de rollback.

## Estado

**Fase 0 - Scaffold.** Estructura del proyecto y entorno listos. Sin lógica de
negocio implementada todavía.

## Módulos

| Módulo | Responsabilidad |
| --- | --- |
| **M1** - `m1_ingest` | Ingesta y normalización de reportes de OWASP ZAP. |
| **M2** - `m2_generator` | Generación determinista de reglas ModSecurity desde plantillas Jinja2. |
| **M3** - `m3_validator` | Validación de sintaxis, detección y falsos positivos con tráfico benigno. |
| **M4** - `m4_activator` | Activación atómica de parches y rollback determinista. |
| **M5** - `m5_reporter` | Reportes, evidencias y trazabilidad de cada ejecución. |

Módulos de soporte:

- `config` - configuración global.
- `models` - modelos Pydantic del dominio.
- `trigger_api` - API FastAPI para disparar ejecuciones.
- `waf_adapter` - adaptador de ModSecurity v3 / OWASP CRS v4.
- `cli` - punto de entrada de línea de comandos (`vpatch`).

## Estructura

```text
zap-modsec-vpatch/
├── src/vpatch/
│   ├── __init__.py
│   ├── config.py
│   ├── models.py
│   ├── cli.py
│   ├── trigger_api.py
│   ├── waf_adapter.py
│   ├── m1_ingest.py
│   ├── m2_generator.py
│   ├── m3_validator.py
│   ├── m4_activator.py
│   └── m5_reporter.py
├── templates/
│   ├── cwe_89_sqli.conf.j2
│   └── cwe_79_xss.conf.j2
├── data/
│   ├── zap_reports/
│   ├── benign_traffic/
│   └── state/
├── tests/
│   ├── __init__.py
│   └── test_smoke.py
├── pyproject.toml
├── .gitignore
└── README.md
```

## Requisitos

- Python >= 3.10
- Dependencias: `pydantic`, `jinja2`, `requests`, `fastapi`, `uvicorn`, `pytest`
- Para fases posteriores: ModSecurity v3, OWASP CRS v4 y un servidor web
  (Nginx/Apache) con el conector correspondiente.

## Puesta en marcha

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
pytest
```

## Principios de diseño

1. **Determinismo:** la misma entrada produce exactamente el mismo parche.
2. **Validar antes de activar:** ninguna regla se despliega sin pasar M3.
3. **Reversibilidad:** todo parche activado puede revertirse desde su estado.
4. **Trazabilidad:** cada ejecución deja evidencia reproducible (M5).
