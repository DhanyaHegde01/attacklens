from attacklens.report.models import Category, Finding, Severity
from attacklens.report.scoring import compute_risk_score, severity_rank


def _finding(sev: Severity) -> Finding:
    return Finding(
        id="test",
        title="t",
        severity=sev,
        category=Category.RECON,
        target="example.com",
        description="d",
    )


def test_no_findings_zero_score():
    assert compute_risk_score([]) == 0


def test_score_monotonic_with_severity():
    low = compute_risk_score([_finding(Severity.LOW)])
    med = compute_risk_score([_finding(Severity.MEDIUM)])
    high = compute_risk_score([_finding(Severity.HIGH)])
    crit = compute_risk_score([_finding(Severity.CRITICAL)])
    assert low < med < high < crit


def test_score_bounded_by_100():
    many = [_finding(Severity.CRITICAL)] * 50
    assert 0 <= compute_risk_score(many) <= 100


def test_info_findings_do_not_increase_score():
    only_info = [_finding(Severity.INFO)] * 10
    assert compute_risk_score(only_info) == 0


def test_severity_rank_orders_correctly():
    assert severity_rank(Severity.INFO) < severity_rank(Severity.LOW)
    assert severity_rank(Severity.LOW) < severity_rank(Severity.MEDIUM)
    assert severity_rank(Severity.MEDIUM) < severity_rank(Severity.HIGH)
    assert severity_rank(Severity.HIGH) < severity_rank(Severity.CRITICAL)
