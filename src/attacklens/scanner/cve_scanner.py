"""CVE lookup for detected software via the NIST NVD API.

NVD REST API 2.0 reference: https://nvd.nist.gov/developers/vulnerabilities

Rate limits (public):
- Without API key: 5 requests per 30-second rolling window.
- With API key: 50 requests per 30-second rolling window.

We serialize requests and sleep between them to stay well under the limit,
because a single burst of concurrent requests trips a 403 that stays sticky
for the next window. Sequential requests trade some latency for reliability.

CVSS scores are mapped to AttackLens severities via `cvss_to_severity` in
`report.models`. When multiple CVSS versions are present, we prefer v3.1 →
v3.0 → v2 in that order.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import httpx

from attacklens.config import SETTINGS
from attacklens.report.models import (
    Category,
    DetectedSoftware,
    Finding,
    Severity,
    cvss_to_severity,
)


_NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_MAX_SOFTWARE_TO_LOOKUP = 5
_MAX_CVES_PER_SOFTWARE = 5
_MIN_REPORTED_SEVERITY = Severity.MEDIUM

_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _pick_cvss_score(cve_obj: dict[str, Any]) -> Optional[float]:
    metrics = cve_obj.get("metrics", {}) or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        for e in entries:
            data = e.get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def _pick_description(cve_obj: dict[str, Any]) -> str:
    descs = cve_obj.get("descriptions") or []
    for d in descs:
        if d.get("lang") == "en":
            return (d.get("value") or "").strip()
    if descs:
        return (descs[0].get("value") or "").strip()
    return ""


def _references(cve_obj: dict[str, Any]) -> list[str]:
    refs = cve_obj.get("references") or []
    return [r.get("url") for r in refs if r.get("url")][:5]


def _query_url(name: str, version: Optional[str]) -> tuple[str, dict[str, str]]:
    if version:
        keyword = f"{name} {version}"
    else:
        keyword = name
    params = {
        "keywordSearch": keyword,
        "keywordExactMatch": "",
        "resultsPerPage": "20",
    }
    return _NVD_ENDPOINT, params


async def _query_nvd(
    client: httpx.AsyncClient, name: str, version: Optional[str]
) -> Optional[list[dict[str, Any]]]:
    url, params = _query_url(name, version)
    headers = {"User-Agent": SETTINGS.user_agent}
    if SETTINGS.nvd_api_key:
        headers["apiKey"] = SETTINGS.nvd_api_key
    try:
        r = await client.get(url, params=params, headers=headers)
        if r.status_code != 200:
            return None
        payload = r.json()
    except (httpx.HTTPError, ValueError):
        return None
    vulns = payload.get("vulnerabilities") or []
    return [v.get("cve") for v in vulns if isinstance(v, dict) and v.get("cve")]


def _cves_to_findings(
    software: DetectedSoftware, cves: list[dict[str, Any]]
) -> list[Finding]:
    findings: list[Finding] = []

    ranked: list[tuple[Optional[float], dict[str, Any]]] = []
    for cve in cves:
        score = _pick_cvss_score(cve)
        ranked.append((score, cve))
    ranked.sort(key=lambda x: (x[0] is not None, x[0] or 0.0), reverse=True)

    for score, cve in ranked[:_MAX_CVES_PER_SOFTWARE]:
        sev = cvss_to_severity(score)
        if _SEVERITY_ORDER[sev] < _SEVERITY_ORDER[_MIN_REPORTED_SEVERITY]:
            continue
        cve_id = cve.get("id", "CVE-UNKNOWN")
        desc = _pick_description(cve)
        short_desc = (desc[:400] + "…") if len(desc) > 400 else desc
        version_str = f" {software.version}" if software.version else ""
        findings.append(
            Finding(
                id=f"cve.{cve_id.lower()}",
                title=f"{cve_id} may affect {software.name}{version_str} (CVSS {score if score is not None else 'N/A'})",
                severity=sev,
                category=Category.CVE,
                target=software.name if not software.version else f"{software.name} {software.version}",
                description=(
                    f"NVD reports {cve_id} against `{software.name}` — this scan detected "
                    f"`{software.name}{version_str}` on the target. Confirm exposure before "
                    "assuming exploitability: description below is upstream, may or may not "
                    "apply to your specific build.\n\n" + short_desc
                ),
                evidence=f"CVSS base score: {score}",
                remediation=(
                    f"Upgrade `{software.name}` to a patched release. Cross-reference the "
                    "NVD entry to confirm your version is affected and to identify the fixed version."
                ),
                references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"] + _references(cve),
                metadata={
                    "cve_id": cve_id,
                    "cvss_base_score": score,
                    "detected_software": software.name,
                    "detected_version": software.version,
                    "detection_source": software.source,
                },
            )
        )
    return findings


async def scan_cves(software_list: list[DetectedSoftware]) -> list[Finding]:
    """Look up CVEs for each detected software item and emit findings.

    Bounded to `_MAX_SOFTWARE_TO_LOOKUP` items per scan (respect for both
    NVD rate limits and the user's patience). Software items with no
    version are still queried but produce noisier results — that noise
    is filtered by the `_MIN_REPORTED_SEVERITY` threshold.
    """
    findings: list[Finding] = []

    candidates = [s for s in software_list if s.name]
    seen: set[tuple[str, Optional[str]]] = set()
    unique: list[DetectedSoftware] = []
    for s in candidates:
        key = (s.name.lower(), s.version)
        if key in seen:
            continue
        seen.add(key)
        unique.append(s)

    unique = unique[:_MAX_SOFTWARE_TO_LOOKUP]

    if not unique:
        return findings

    delay = 0.7 if SETTINGS.nvd_api_key else 6.5

    async with httpx.AsyncClient(timeout=15.0) as client:
        first = True
        for s in unique:
            if not first:
                await asyncio.sleep(delay)
            first = False
            cves = await _query_nvd(client, s.name, s.version)
            if cves is None:
                findings.append(
                    Finding(
                        id="cve.lookup_unavailable",
                        title="NVD CVE lookup unavailable",
                        severity=Severity.INFO,
                        category=Category.CVE,
                        target=s.name,
                        description=(
                            "The NVD API did not respond (rate-limited or offline). CVE coverage "
                            "in this report may be incomplete. Set `NVD_API_KEY` for a higher rate limit."
                        ),
                    )
                )
                continue
            findings.extend(_cves_to_findings(s, cves))

    if findings and not any(f.id != "cve.lookup_unavailable" for f in findings):
        return findings

    if not findings:
        findings.append(
            Finding(
                id="cve.no_matches",
                title="No CVEs matched detected software",
                severity=Severity.INFO,
                category=Category.CVE,
                target="(all detected software)",
                description=(
                    "NVD returned no vulnerabilities matching the detected software / version "
                    "combinations. Absence of evidence is not evidence of absence — a targeted "
                    "review may still surface issues."
                ),
            )
        )

    return findings


def scan_cves_sync(software_list: list[DetectedSoftware]) -> list[Finding]:
    return asyncio.run(scan_cves(software_list))
