"""Smoke tests de Fase 0: verifican que el paquete y sus módulos importan."""

import importlib

import vpatch

MODULES = [
    "config",
    "models",
    "cli",
    "trigger_api",
    "waf_adapter",
    "m1_ingest",
    "m2_generator",
    "m3_validator",
    "m4_activator",
    "m5_reporter",
]


def test_package_version() -> None:
    assert vpatch.__version__ == "0.1.0"


def test_modules_importable() -> None:
    for name in MODULES:
        importlib.import_module(f"vpatch.{name}")
