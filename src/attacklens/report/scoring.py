"""Risk scoring.

The score is intentionally simple and explainable — a product-thinking
choice. Security teams distrust opaque scores; a transparent weighted
formula is more useful for prioritization conversations.
"""

from __future__ import annotations

from attacklens.report.models import Finding, Severity


_WEIGHTS: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 4,
    Severity.HIGH: 10,
    Severity.CRITICAL: 25,
}

_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_rank(sev: Severity) -> int:
    return _RANK[sev]


def compute_risk_score(findings: list[Finding]) -> int:
    """Aggregate findings into a 0–100 risk score.

    Diminishing-returns saturation is applied so a domain with many
    low-severity findings doesn't unfairly dominate one with a single
    critical finding.
    """
    raw = sum(_WEIGHTS[f.severity] for f in findings)
    if raw == 0:
        return 0
    saturated = 100 * raw / (raw + 40)
    return int(round(saturated))
