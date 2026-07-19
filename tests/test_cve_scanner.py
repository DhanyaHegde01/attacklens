import httpx
import pytest
import respx

from attacklens.report.models import (
    Category,
    DetectedSoftware,
    Severity,
    cvss_to_severity,
)
from attacklens.scanner.cve_scanner import (
    _cves_to_findings,
    _pick_cvss_score,
    _pick_description,
    scan_cves,
)


def test_cvss_to_severity_critical():
    assert cvss_to_severity(9.8) == Severity.CRITICAL
    assert cvss_to_severity(9.0) == Severity.CRITICAL


def test_cvss_to_severity_high():
    assert cvss_to_severity(8.5) == Severity.HIGH
    assert cvss_to_severity(7.0) == Severity.HIGH


def test_cvss_to_severity_medium():
    assert cvss_to_severity(5.5) == Severity.MEDIUM
    assert cvss_to_severity(4.0) == Severity.MEDIUM


def test_cvss_to_severity_low():
    assert cvss_to_severity(2.0) == Severity.LOW


def test_cvss_to_severity_none():
    assert cvss_to_severity(None) == Severity.INFO
    assert cvss_to_severity(0.0) == Severity.INFO


def test_pick_cvss_prefers_v31():
    cve = {
        "metrics": {
            "cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}],
            "cvssMetricV30": [{"cvssData": {"baseScore": 8.0}}],
            "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}],
        }
    }
    assert _pick_cvss_score(cve) == 9.1


def test_pick_cvss_falls_back_to_v30_then_v2():
    cve = {
        "metrics": {
            "cvssMetricV30": [{"cvssData": {"baseScore": 8.0}}],
            "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}],
        }
    }
    assert _pick_cvss_score(cve) == 8.0

    cve = {"metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.5}}]}}
    assert _pick_cvss_score(cve) == 5.5


def test_pick_description_prefers_english():
    cve = {
        "descriptions": [
            {"lang": "es", "value": "una vulnerabilidad"},
            {"lang": "en", "value": "an SQL injection vulnerability"},
        ]
    }
    assert "SQL injection" in _pick_description(cve)


def test_cves_to_findings_filters_below_medium():
    sw = DetectedSoftware(name="nginx", version="1.14.0", source="server_header", evidence="nginx/1.14.0")
    cves = [
        {
            "id": "CVE-2019-0001",
            "descriptions": [{"lang": "en", "value": "low-sev issue"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 2.0}}]},
        }
    ]
    findings = _cves_to_findings(sw, cves)
    assert findings == []


def test_cves_to_findings_emits_for_high_severity():
    sw = DetectedSoftware(name="nginx", version="1.14.0", source="server_header", evidence="nginx/1.14.0")
    cves = [
        {
            "id": "CVE-2021-23017",
            "descriptions": [{"lang": "en", "value": "1-byte memory overwrite in nginx resolver"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]},
            "references": [{"url": "https://example.com/advisory"}],
        }
    ]
    findings = _cves_to_findings(sw, cves)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.category == Category.CVE
    assert "CVE-2021-23017" in f.title
    assert "nginx" in f.title
    assert "nvd.nist.gov" in f.references[0]


def test_cves_to_findings_orders_by_cvss_descending():
    sw = DetectedSoftware(name="apache", version="2.4.0", source="server_header", evidence="Apache/2.4.0")
    cves = [
        {"id": "CVE-A", "descriptions": [{"lang": "en", "value": "a"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}},
        {"id": "CVE-B", "descriptions": [{"lang": "en", "value": "b"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}},
        {"id": "CVE-C", "descriptions": [{"lang": "en", "value": "c"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]}},
    ]
    findings = _cves_to_findings(sw, cves)
    scores = [f.metadata["cvss_base_score"] for f in findings]
    assert scores == sorted(scores, reverse=True)


@pytest.mark.asyncio
@respx.mock
async def test_scan_cves_returns_no_matches_when_nvd_empty():
    respx.get("https://services.nvd.nist.gov/rest/json/cves/2.0").mock(
        return_value=httpx.Response(200, json={"vulnerabilities": []})
    )
    sw = [DetectedSoftware(name="nginx", version="1.99.0", source="server_header", evidence="nginx/1.99.0")]
    findings = await scan_cves(sw)
    assert any(f.id == "cve.no_matches" for f in findings)


@pytest.mark.asyncio
@respx.mock
async def test_scan_cves_flags_unavailable_when_nvd_errors():
    respx.get("https://services.nvd.nist.gov/rest/json/cves/2.0").mock(
        return_value=httpx.Response(503)
    )
    sw = [DetectedSoftware(name="nginx", version="1.99.0", source="server_header", evidence="nginx/1.99.0")]
    findings = await scan_cves(sw)
    assert any(f.id == "cve.lookup_unavailable" for f in findings)


@pytest.mark.asyncio
async def test_scan_cves_returns_empty_when_no_software():
    assert await scan_cves([]) == []
