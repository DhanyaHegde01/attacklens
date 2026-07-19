"""Pydantic models describing a scan and its findings.

The report is the *contract* between the scanner modules, the AI analysis
layer, the CLI, and the UI. All new checks emit `Finding` objects so that
downstream consumers stay stable as we add coverage.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Category(str, Enum):
    RECON = "recon"
    SECURITY_HEADERS = "security_headers"
    TLS = "tls"
    EXPOSED_PATH = "exposed_path"
    SECRET_LEAK = "secret_leak"
    THIRD_PARTY = "third_party"
    DNS = "dns"
    TECH = "tech"
    CVE = "cve"


class DetectedSoftware(BaseModel):
    """Software fingerprinted from public HTTP responses / HTML."""

    name: str
    version: Optional[str] = None
    source: str = Field(..., description="Where we detected it: 'server_header', 'x_powered_by', 'meta_generator', 'script_src'")
    evidence: str


def cvss_to_severity(score: Optional[float]) -> "Severity":
    """Map a CVSS v3 base score to an AttackLens severity bucket."""
    if score is None:
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


class Finding(BaseModel):
    """A single observation from the scanner.

    Findings are intentionally lightweight so both rule-based and AI-driven
    consumers can operate on them without special-casing.
    """

    id: str = Field(..., description="Stable slug for this check, e.g. 'header.missing_hsts'")
    title: str
    severity: Severity
    category: Category
    target: str = Field(..., description="URL, host, path, or asset the finding applies to")
    description: str
    evidence: Optional[str] = Field(
        default=None,
        description="Truncated raw evidence (e.g. matched string, header value). Sensitive values must be redacted.",
    )
    remediation: Optional[str] = None
    references: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanMeta(BaseModel):
    domain: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    scanner_version: str
    llm_provider: Optional[str] = None
    modules_run: list[str] = Field(default_factory=list)


class AIAssessment(BaseModel):
    executive_summary: str
    prioritized_actions: list[str]
    business_impact_narrative: str
    generated_by: str = Field(..., description="Provider tag, e.g. 'openai:gpt-4o-mini' or 'rule-based'")


class ScanReport(BaseModel):
    meta: ScanMeta
    findings: list[Finding] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    risk_score: int = Field(default=0, description="0 (clean) – 100 (severe)")
    ai_assessment: Optional[AIAssessment] = None

    def by_severity(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def counts(self) -> dict[str, int]:
        return {s.value: len(self.by_severity(s)) for s in Severity}
