"""End-to-end scan orchestration.

`scan_domain(domain)` is the single entry point used by both the CLI and
the Streamlit UI, so demo and library usage stay consistent.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Callable, Optional

import tldextract

from attacklens import __version__


_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)
from attacklens.ai.analyzer import analyze_with_ai
from attacklens.config import SETTINGS
from attacklens.report.models import Finding, ScanMeta, ScanReport
from attacklens.report.scoring import compute_risk_score
from attacklens.scanner.cve_scanner import scan_cves
from attacklens.scanner.dns_scanner import scan_dns
from attacklens.scanner.exposed_paths import scan_exposed_paths
from attacklens.scanner.headers import scan_security_headers
from attacklens.scanner.secrets import scan_secrets
from attacklens.scanner.subdomain import enumerate_subdomains
from attacklens.scanner.tech_detection import scan_tech
from attacklens.scanner.tls_scanner import scan_tls


ProgressCallback = Optional[Callable[[str], None]]


def _normalize_domain(target: str) -> str:
    target = target.strip().lower()
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix) :]
    target = target.split("/")[0].split(":")[0]
    ext = _TLD_EXTRACT(target)
    if ext.suffix and ext.domain:
        return ".".join(p for p in (ext.subdomain, ext.domain, ext.suffix) if p)
    return target


def _to_https(host: str) -> str:
    return f"https://{host}"


async def _run_scan(
    domain: str,
    use_ai: bool,
    use_cve: bool,
    on_progress: ProgressCallback,
) -> ScanReport:
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()

    def notify(msg: str) -> None:
        if on_progress:
            on_progress(msg)

    modules_run: list[str] = []
    all_findings: list[Finding] = []

    notify("Enumerating subdomains via Certificate Transparency…")
    subs, sub_findings = await enumerate_subdomains(domain)
    all_findings.extend(sub_findings)
    modules_run.append("subdomain")

    notify("Inspecting DNS records (SPF, DMARC, MX, TXT)…")
    all_findings.extend(await scan_dns(domain))
    modules_run.append("dns")

    base_url = _to_https(domain)

    notify("Analyzing HTTP response headers…")
    all_findings.extend(await scan_security_headers(base_url))
    modules_run.append("headers")

    notify("Probing TLS / certificate posture…")
    all_findings.extend(await scan_tls(domain))
    modules_run.append("tls")

    notify("Checking for commonly-exposed sensitive paths…")
    all_findings.extend(await scan_exposed_paths(base_url))
    modules_run.append("exposed_paths")

    notify("Scanning HTML and JS assets for leaked secrets…")
    all_findings.extend(await scan_secrets(base_url))
    modules_run.append("secrets")

    notify("Fingerprinting software stack…")
    detected_software, tech_findings = await scan_tech(base_url)
    all_findings.extend(tech_findings)
    modules_run.append("tech_detection")

    if use_cve and detected_software:
        notify(
            f"Querying NVD for CVEs affecting {len(detected_software[:5])} detected software items "
            "(this may take 30-60s due to NVD rate limits)…"
        )
        all_findings.extend(await scan_cves(detected_software))
        modules_run.append("cve_scanner")

    risk_score = compute_risk_score(all_findings)

    ai_assessment = None
    provider = None
    if use_ai:
        notify("Generating AI-powered executive analysis…")
        ai_assessment = analyze_with_ai(domain, all_findings, risk_score)
        provider = ai_assessment.generated_by

    completed = datetime.now(timezone.utc)
    duration = time.perf_counter() - t0

    meta = ScanMeta(
        domain=domain,
        started_at=started,
        completed_at=completed,
        duration_seconds=round(duration, 2),
        scanner_version=__version__,
        llm_provider=provider,
        modules_run=modules_run,
    )

    return ScanReport(
        meta=meta,
        findings=all_findings,
        subdomains=subs[: SETTINGS.max_subdomains],
        risk_score=risk_score,
        ai_assessment=ai_assessment,
    )


def scan_domain(
    target: str,
    *,
    use_ai: bool = True,
    use_cve: bool = False,
    on_progress: ProgressCallback = None,
) -> ScanReport:
    """Run the full scan pipeline against a domain (blocking API).

    Parameters
    ----------
    target : str
        Domain (with or without scheme). Only the hostname is used.
    use_ai : bool
        Whether to run the LLM analysis layer (falls back to rules if no provider).
    use_cve : bool
        Whether to query NVD for CVEs against fingerprinted software.
        Off by default because NVD rate limits add 30–60s to the scan.
    on_progress : callable, optional
        Invoked with a human-readable status string as each stage begins.
    """
    domain = _normalize_domain(target)
    if not domain:
        raise ValueError(f"Could not parse a valid domain from: {target!r}")
    return asyncio.run(_run_scan(domain, use_ai, use_cve, on_progress))
