from datetime import datetime, timezone

from attacklens.report.exporter import to_json, to_markdown
from attacklens.report.models import (
    AIAssessment,
    Category,
    Finding,
    ScanMeta,
    ScanReport,
    Severity,
)


def _sample_report() -> ScanReport:
    meta = ScanMeta(
        domain="example.com",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        completed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        duration_seconds=1.23,
        scanner_version="0.1.0",
        llm_provider="rule-based",
        modules_run=["subdomain", "dns"],
    )
    findings = [
        Finding(
            id="header.missing_hsts",
            title="Missing HSTS",
            severity=Severity.HIGH,
            category=Category.SECURITY_HEADERS,
            target="https://example.com",
            description="HSTS not set.",
            remediation="Set HSTS.",
        ),
        Finding(
            id="dns.dmarc_missing",
            title="DMARC missing",
            severity=Severity.MEDIUM,
            category=Category.DNS,
            target="example.com",
            description="No DMARC.",
        ),
    ]
    return ScanReport(
        meta=meta,
        findings=findings,
        subdomains=["www.example.com", "api.example.com"],
        risk_score=42,
        ai_assessment=AIAssessment(
            executive_summary="Summary here.",
            prioritized_actions=["Do X", "Do Y"],
            business_impact_narrative="Impact narrative.",
            generated_by="rule-based",
        ),
    )


def test_markdown_export_contains_key_sections():
    md = to_markdown(_sample_report())
    assert "AttackLens Report" in md
    assert "example.com" in md
    assert "risk score" in md.lower()
    assert "Executive Summary" in md
    assert "Prioritized Actions" in md
    assert "Missing HSTS" in md
    assert "DMARC missing" in md
    assert "www.example.com" in md


def test_json_export_roundtrips():
    report = _sample_report()
    text = to_json(report)
    assert "example.com" in text
    assert "risk_score" in text
    assert "prioritized_actions" in text


def test_empty_findings_render_cleanly():
    meta = ScanMeta(domain="clean.com", scanner_version="0.1.0")
    report = ScanReport(meta=meta, risk_score=0)
    md = to_markdown(report)
    assert "No findings" in md
