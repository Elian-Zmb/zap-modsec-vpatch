"""Modelos de datos del dominio para zap-modsec-vpatch."""

from __future__ import annotations

import hashlib
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator


class VulnType(str, Enum):
    """Tipos de vulnerabilidad soportados por el motor."""

    SQLI = "CWE-89"
    XSS = "CWE-79"


CWE_TO_VULN_TYPE: dict[str, VulnType] = {
    "89": VulnType.SQLI,
    "79": VulnType.XSS,
}


def compute_finding_id(method: str, path: str, param: str, cwe_id: str) -> str:
    """Calcula el ID determinista de 12 caracteres de un hallazgo.

    La clave canónica es ``method|path|param|cwe_id`` (método en mayúsculas).
    """

    canonical = "|".join(
        (
            method.strip().upper(),
            path.strip(),
            param.strip(),
            cwe_id.strip(),
        )
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


class NormalizedFinding(BaseModel):
    """Hallazgo de ZAP normalizado y listo para M2."""

    finding_id: str = Field(
        default="",
        description="SHA-256 corto (12 hex) de method|path|param|cwe_id",
    )
    cwe_id: str
    vuln_type: VulnType
    method: str
    path: str
    param: str
    attack: str
    evidence: str = ""
    zap_alert_name: str
    zap_alert_refs: list[str] = Field(default_factory=list)
    sample_uri: str = ""
    confirmed: bool = False
    confirmation_detail: str = ""

    @field_validator("cwe_id", mode="before")
    @classmethod
    def _normalize_cwe_id(cls, value: object) -> str:
        text = str(value).strip()
        if text not in CWE_TO_VULN_TYPE:
            raise ValueError("cwe_id debe ser '89' (SQLi) o '79' (XSS)")
        return text

    @field_validator("method", mode="before")
    @classmethod
    def _normalize_method(cls, value: object) -> str:
        text = str(value).strip().upper()
        if not text:
            raise ValueError("method no puede estar vacío")
        return text

    @field_validator("path", mode="before")
    @classmethod
    def _normalize_path(cls, value: object) -> str:
        text = str(value).strip()
        if not text:
            raise ValueError("path no puede estar vacío")
        if not text.startswith("/"):
            text = "/" + text
        return text

    @field_validator("param", mode="before")
    @classmethod
    def _normalize_param(cls, value: object) -> str:
        text = str(value).strip()
        if not text:
            raise ValueError("param no puede estar vacío")
        return text

    @field_validator(
        "attack",
        "evidence",
        "sample_uri",
        "confirmation_detail",
        "zap_alert_name",
        mode="before",
    )
    @classmethod
    def _coerce_text(cls, value: object) -> str:
        return "" if value is None else str(value)

    @field_validator("zap_alert_refs", mode="before")
    @classmethod
    def _normalize_refs(cls, value: object) -> list[str]:
        if value is None:
            return []
        values = [value] if isinstance(value, (str, int)) else list(value)  # type: ignore[arg-type]
        refs: list[str] = []
        for ref in values:
            text = "" if ref is None else str(ref).strip()
            if text and text not in refs:
                refs.append(text)
        return refs

    @model_validator(mode="after")
    def _validate_and_compute_id(self) -> "NormalizedFinding":
        expected_type = CWE_TO_VULN_TYPE[self.cwe_id]
        if self.vuln_type != expected_type:
            raise ValueError(
                f"vuln_type {self.vuln_type.value} no corresponde a "
                f"cwe_id {self.cwe_id}"
            )

        expected_id = compute_finding_id(
            self.method, self.path, self.param, self.cwe_id
        )
        if self.finding_id and self.finding_id != expected_id:
            raise ValueError(
                "finding_id no coincide con el hash determinista esperado "
                f"({expected_id})"
            )
        self.finding_id = expected_id
        return self


class RuleMode(str, Enum):
    """Modo de ejecución de una regla virtual."""

    DETECTION = "detection"
    BLOCKING = "blocking"


class VirtualPatchRule(BaseModel):
    """Regla ModSecurity generada para un hallazgo normalizado."""

    rule_id: int = Field(ge=900000, le=909999)
    finding_id: str = Field(min_length=1)
    cwe_id: str
    method: str
    path: str
    param: str
    mode: RuleMode
    version: int = Field(default=1, ge=1)
    secrule_text: str = Field(min_length=1)

    @field_validator("cwe_id", mode="before")
    @classmethod
    def _normalize_cwe_id(cls, value: object) -> str:
        text = str(value).strip()
        if text not in CWE_TO_VULN_TYPE:
            raise ValueError("cwe_id debe ser '89' (SQLi) o '79' (XSS)")
        return text

    @field_validator("method", mode="before")
    @classmethod
    def _normalize_method(cls, value: object) -> str:
        text = str(value).strip().upper()
        if not text:
            raise ValueError("method no puede estar vacío")
        return text

    @field_validator("path", mode="before")
    @classmethod
    def _normalize_path(cls, value: object) -> str:
        text = str(value).strip()
        if not text:
            raise ValueError("path no puede estar vacío")
        if not text.startswith("/"):
            text = "/" + text
        return text

    @field_validator("param", mode="before")
    @classmethod
    def _normalize_param(cls, value: object) -> str:
        text = str(value).strip()
        if not text:
            raise ValueError("param no puede estar vacío")
        return text


class ValidationStatus(str, Enum):
    """Resultado de validación de una regla virtual."""

    APPROVED = "approved"
    REJECTED = "rejected"


class ValidationResult(BaseModel):
    """Resultado de M3 para una regla concreta."""

    rule_id: int
    finding_id: str
    status: ValidationStatus
    attack_detected: bool
    false_positives: int = Field(ge=0)
    benign_requests_sent: int = Field(ge=0)
    detail: str


class PatchStatus(str, Enum):
    """Estado de ciclo de vida de un parche virtual."""

    ACTIVE = "active"
    REJECTED = "rejected"
    REVERTED = "reverted"
    RETIRED = "retired"


class PatchRecord(BaseModel):
    """Registro persistente y trazable de un parche virtual."""

    rule_id: int
    finding_id: str
    cwe_id: str
    method: str
    path: str
    param: str
    zap_alert_refs: list[str] = Field(default_factory=list)
    version: int = Field(default=1, ge=1)
    status: PatchStatus
    secrule_text: str = Field(min_length=1)
    updated_at: str
    detail: str = ""


class PatchStateStore(BaseModel):
    """Estado completo del motor, indexado por ``finding_id``."""

    patches: dict[str, PatchRecord] = Field(default_factory=dict)


__all__ = [
    "VulnType",
    "RuleMode",
    "ValidationStatus",
    "PatchStatus",
    "NormalizedFinding",
    "VirtualPatchRule",
    "ValidationResult",
    "PatchRecord",
    "PatchStateStore",
    "CWE_TO_VULN_TYPE",
    "compute_finding_id",
]
