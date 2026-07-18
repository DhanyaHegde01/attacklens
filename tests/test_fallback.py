from attacklens.ai.fallback import build_rule_based_summary
from attacklens.report.models import Category, Finding, Severity


def _f(sev: Severity, title: str = "t", remediation: str = "fix it") -> Finding:
    return Finding(
        id="test",
        title=title,
        severity=sev,
        category=Category.RECON,
        target="example.com",
        description="desc",
        remediation=remediation,
    )


def test_empty_findings_gives_clean_summary():
    summary = build_rule_based_summary("example.com", [], 0)
    assert "no material issues" in summary["executive_summary"].lower()
    assert summary["prioritized_actions"]


def test_critical_findings_lead_prioritized_actions():
    findings = [
        _f(Severity.LOW, "low1"),
        _f(Severity.CRITICAL, "crit1"),
        _f(Severity.HIGH, "high1"),
    ]
    summary = build_rule_based_summary("example.com", findings, 80)
    actions = summary["prioritized_actions"]
    assert any("crit1" in a for a in actions)
    assert any("high1" in a for a in actions)


def test_medium_only_still_produces_actions():
    findings = [_f(Severity.MEDIUM, "med1")]
    summary = build_rule_based_summary("example.com", findings, 20)
    assert summary["prioritized_actions"]
    assert any("med1" in a for a in summary["prioritized_actions"])
