"""HTTP security-header inspection.

Each check maps to a well-known OWASP/Mozilla recommendation, and each
finding carries a concrete remediation string so a report is actionable
without additional research.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Optional

import httpx

from attacklens.config import SETTINGS
from attacklens.report.models import Category, Finding, Severity


@dataclass(frozen=True)
class HeaderCheck:
    name: str
    finding_id: str
    severity: Severity
    description: str
    remediation: str
    reference: str


_CHECKS: list[HeaderCheck] = [
    HeaderCheck(
        name="Strict-Transport-Security",
        finding_id="header.missing_hsts",
        severity=Severity.HIGH,
        description=(
            "HSTS is not set. Users can be downgraded to HTTP and MITM'd on their "
            "first visit or after cookie loss."
        ),
        remediation="Set `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    ),
    HeaderCheck(
        name="Content-Security-Policy",
        finding_id="header.missing_csp",
        severity=Severity.MEDIUM,
        description=(
            "No CSP header. The browser will execute any injected script, "
            "significantly increasing XSS blast radius."
        ),
        remediation="Deploy a `Content-Security-Policy` starting with `default-src 'self'` and tighten iteratively.",
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    ),
    HeaderCheck(
        name="X-Content-Type-Options",
        finding_id="header.missing_xcto",
        severity=Severity.LOW,
        description="Browsers may MIME-sniff responses, enabling content-type confusion attacks.",
        remediation="Set `X-Content-Type-Options: nosniff`.",
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    ),
    HeaderCheck(
        name="X-Frame-Options",
        finding_id="header.missing_xfo",
        severity=Severity.LOW,
        description="No clickjacking defence. The site can be framed and used in UI-redress attacks.",
        remediation="Set `X-Frame-Options: DENY` or use CSP `frame-ancestors 'none'`.",
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    ),
    HeaderCheck(
        name="Referrer-Policy",
        finding_id="header.missing_referrer_policy",
        severity=Severity.LOW,
        description="Full Referer may leak internal URLs (with query params) to third parties.",
        remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter.",
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    ),
    HeaderCheck(
        name="Permissions-Policy",
        finding_id="header.missing_permissions_policy",
        severity=Severity.INFO,
        description="Permissions-Policy (formerly Feature-Policy) is unset. Third-party iframes can request sensitive browser features.",
        remediation="Set a `Permissions-Policy` denying features you don't need (`camera=(), microphone=(), geolocation=()`).",
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    ),
]


_DEPRECATED_LEAKS = [
    ("Server", "header.server_banner", "The `Server` header discloses software and version."),
    ("X-Powered-By", "header.powered_by_banner", "`X-Powered-By` discloses the application stack."),
    ("X-AspNet-Version", "header.aspnet_banner", "`X-AspNet-Version` leaks framework version."),
]


async def _fetch(url: str) -> Optional[httpx.Response]:
    try:
        async with httpx.AsyncClient(
            timeout=SETTINGS.http_timeout,
            headers={"User-Agent": SETTINGS.user_agent},
            follow_redirects=True,
        ) as client:
            return await client.get(url)
    except httpx.HTTPError:
        return None


async def scan_security_headers(target_url: str) -> list[Finding]:
    findings: list[Finding] = []
    resp = await _fetch(target_url)
    if resp is None:
        findings.append(
            Finding(
                id="header.unreachable",
                title="Host unreachable for header analysis",
                severity=Severity.INFO,
                category=Category.SECURITY_HEADERS,
                target=target_url,
                description="Could not fetch the host to inspect response headers.",
            )
        )
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}

    for check in _CHECKS:
        if check.name.lower() not in headers:
            findings.append(
                Finding(
                    id=check.finding_id,
                    title=f"Missing security header: {check.name}",
                    severity=check.severity,
                    category=Category.SECURITY_HEADERS,
                    target=target_url,
                    description=check.description,
                    remediation=check.remediation,
                    references=[check.reference],
                )
            )

    for name, fid, desc in _DEPRECATED_LEAKS:
        val = headers.get(name.lower())
        if val:
            findings.append(
                Finding(
                    id=fid,
                    title=f"Information disclosure via `{name}`",
                    severity=Severity.LOW,
                    category=Category.SECURITY_HEADERS,
                    target=target_url,
                    description=desc,
                    evidence=f"{name}: {val[:120]}",
                    remediation=f"Strip the `{name}` response header at the load balancer / server config.",
                )
            )

    hsts = headers.get("strict-transport-security")
    if hsts and "max-age=" in hsts.lower():
        try:
            max_age = int(hsts.lower().split("max-age=")[1].split(";")[0].strip())
            if max_age < 15552000:
                findings.append(
                    Finding(
                        id="header.hsts_short_max_age",
                        title="HSTS max-age is too short",
                        severity=Severity.LOW,
                        category=Category.SECURITY_HEADERS,
                        target=target_url,
                        description=f"HSTS max-age is only {max_age} seconds. Attackers may be able to strip HTTPS after a browser restart.",
                        evidence=hsts[:200],
                        remediation="Set `max-age` to at least 15552000 (6 months); 31536000 (1 year) is recommended for preload.",
                    )
                )
        except (ValueError, IndexError):
            pass

    return findings


def scan_security_headers_sync(target_url: str) -> list[Finding]:
    return asyncio.run(scan_security_headers(target_url))
