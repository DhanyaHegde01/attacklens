"""TLS / certificate posture.

Uses only stdlib `ssl` + `socket` — no external OpenSSL binaries required —
so the scan runs identically inside and outside a container.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone

from attacklens.config import SETTINGS
from attacklens.report.models import Category, Finding, Severity


def _blocking_tls_probe(hostname: str, port: int = 443) -> tuple[dict | None, str | None]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        with socket.create_connection((hostname, port), timeout=SETTINGS.http_timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
                return cert, version
    except (ssl.SSLError, socket.error, socket.timeout, OSError):
        return None, None


async def scan_tls(hostname: str) -> list[Finding]:
    findings: list[Finding] = []

    loop = asyncio.get_running_loop()
    cert, version = await loop.run_in_executor(None, _blocking_tls_probe, hostname)

    if cert is None:
        findings.append(
            Finding(
                id="tls.handshake_failed",
                title="TLS handshake failed",
                severity=Severity.MEDIUM,
                category=Category.TLS,
                target=hostname,
                description=(
                    "Could not complete a TLS handshake on port 443. The host may not "
                    "serve HTTPS, may present an invalid certificate, or may be "
                    "using a deprecated protocol version."
                ),
                remediation="Ensure port 443 is served with a valid, publicly trusted certificate and TLS 1.2+.",
            )
        )
        return findings

    not_after_str = cert.get("notAfter")
    if not_after_str:
        try:
            expires = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expires - datetime.now(timezone.utc)).days

            if days_left < 0:
                findings.append(
                    Finding(
                        id="tls.expired",
                        title="TLS certificate is expired",
                        severity=Severity.CRITICAL,
                        category=Category.TLS,
                        target=hostname,
                        description=f"Certificate expired {abs(days_left)} days ago. Users see browser warnings.",
                        evidence=not_after_str,
                        remediation="Renew the certificate immediately; automate renewal via ACME (Let's Encrypt) or your CA's API.",
                    )
                )
            elif days_left < 15:
                findings.append(
                    Finding(
                        id="tls.expiring_soon",
                        title=f"TLS certificate expires in {days_left} days",
                        severity=Severity.HIGH,
                        category=Category.TLS,
                        target=hostname,
                        description="Certificate is about to expire. Automate renewal to avoid outage.",
                        evidence=not_after_str,
                        remediation="Automate certificate renewal at least 30 days before expiry.",
                    )
                )
            elif days_left < 30:
                findings.append(
                    Finding(
                        id="tls.renewal_reminder",
                        title=f"TLS certificate expires in {days_left} days",
                        severity=Severity.LOW,
                        category=Category.TLS,
                        target=hostname,
                        description="Renewal window approaching.",
                        evidence=not_after_str,
                    )
                )
        except ValueError:
            pass

    if version and version in ("TLSv1", "TLSv1.1"):
        findings.append(
            Finding(
                id="tls.deprecated_version",
                title=f"Deprecated TLS version negotiated ({version})",
                severity=Severity.HIGH,
                category=Category.TLS,
                target=hostname,
                description="TLS 1.0/1.1 are deprecated by all major browsers and standards bodies.",
                evidence=version,
                remediation="Disable TLS 1.0 and 1.1 at the server / load balancer; require TLS 1.2+ (prefer 1.3).",
                references=["https://datatracker.ietf.org/doc/html/rfc8996"],
            )
        )

    issuer_parts = cert.get("issuer", ())
    issuer_flat = ", ".join(v for pair in issuer_parts for _, v in pair)

    findings.append(
        Finding(
            id="tls.summary",
            title="TLS handshake succeeded",
            severity=Severity.INFO,
            category=Category.TLS,
            target=hostname,
            description=f"Negotiated {version}; issued by {issuer_flat or 'unknown issuer'}.",
            metadata={"protocol": version, "not_after": not_after_str, "issuer": issuer_flat},
        )
    )

    return findings


def scan_tls_sync(hostname: str) -> list[Finding]:
    return asyncio.run(scan_tls(hostname))
