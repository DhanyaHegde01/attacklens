"""Passive subdomain enumeration via public Certificate Transparency (crt.sh).

Certificate Transparency is a legally-mandated public log system, so this
is entirely passive reconnaissance — no unauthorised interaction with the
target infrastructure.
"""

from __future__ import annotations

import asyncio
from typing import Iterable

import httpx

from attacklens.config import SETTINGS
from attacklens.report.models import Category, Finding, Severity


_CRT_SH_URL = "https://crt.sh/"


def _clean(names: Iterable[str], root: str) -> list[str]:
    out: set[str] = set()
    root = root.lower().lstrip(".")
    for raw in names:
        for name in raw.splitlines():
            name = name.strip().lower().lstrip("*.")
            if not name or "@" in name or " " in name:
                continue
            if not name.endswith(root):
                continue
            out.add(name)
    return sorted(out)


async def enumerate_subdomains(domain: str) -> tuple[list[str], list[Finding]]:
    """Return (subdomains, findings). Findings are typically INFO-level."""
    findings: list[Finding] = []
    params = {"q": f"%.{domain}", "output": "json"}

    try:
        async with httpx.AsyncClient(
            timeout=SETTINGS.http_timeout * 3,
            headers={"User-Agent": SETTINGS.user_agent},
            follow_redirects=True,
        ) as client:
            r = await client.get(_CRT_SH_URL, params=params)
            r.raise_for_status()
            data = r.json()
    except (httpx.HTTPError, ValueError):
        findings.append(
            Finding(
                id="recon.crtsh_unavailable",
                title="Subdomain enumeration source unavailable",
                severity=Severity.INFO,
                category=Category.RECON,
                target=domain,
                description="crt.sh did not respond in time. Subdomain coverage in this report may be incomplete.",
            )
        )
        return [], findings

    raw_names = [row.get("name_value", "") for row in data if isinstance(row, dict)]
    subs = _clean(raw_names, domain)

    findings.append(
        Finding(
            id="recon.subdomains_discovered",
            title=f"{len(subs)} subdomains discovered via Certificate Transparency",
            severity=Severity.INFO,
            category=Category.RECON,
            target=domain,
            description=(
                "Passive discovery via crt.sh. A large attack surface increases "
                "the number of assets that must be defended and monitored."
            ),
            metadata={"count": len(subs)},
        )
    )

    if len(subs) >= 200:
        findings.append(
            Finding(
                id="recon.large_attack_surface",
                title="Very large public attack surface",
                severity=Severity.LOW,
                category=Category.RECON,
                target=domain,
                description=(
                    f"{len(subs)} subdomains found. Consider inventorying and "
                    "consolidating rarely-used assets to reduce exposure."
                ),
                remediation="Sunset unused subdomains and gate staging/QA environments behind SSO or VPN.",
            )
        )

    return subs, findings


def enumerate_subdomains_sync(domain: str) -> tuple[list[str], list[Finding]]:
    return asyncio.run(enumerate_subdomains(domain))
