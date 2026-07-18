"""Check for commonly-exposed sensitive paths.

We ONLY issue HEAD/GET requests to well-known paths (equivalent to what any
crawler would do) and never attempt to bypass authentication. This keeps the
tool firmly within passive reconnaissance / configuration-audit territory.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import httpx

from attacklens.config import SETTINGS
from attacklens.report.models import Category, Finding, Severity


@dataclass(frozen=True)
class PathCheck:
    path: str
    finding_id: str
    severity: Severity
    description: str
    remediation: str


_CHECKS: list[PathCheck] = [
    PathCheck(
        path="/.env",
        finding_id="path.dotenv_exposed",
        severity=Severity.CRITICAL,
        description="A `.env` file is served publicly. These typically contain database credentials, API keys, and secrets.",
        remediation="Move `.env` outside the web root and add explicit web-server deny rules for dotfiles.",
    ),
    PathCheck(
        path="/.git/config",
        finding_id="path.git_exposed",
        severity=Severity.HIGH,
        description="`.git/` directory is served. Attackers can reconstruct the source repository.",
        remediation="Deny access to `.git/` at the web-server or CDN layer; do not deploy the `.git/` directory.",
    ),
    PathCheck(
        path="/.aws/credentials",
        finding_id="path.aws_credentials_exposed",
        severity=Severity.CRITICAL,
        description="An AWS credentials file is served publicly.",
        remediation="Remove the file from the web root immediately and rotate the exposed AWS keys.",
    ),
    PathCheck(
        path="/config.json",
        finding_id="path.config_json_exposed",
        severity=Severity.MEDIUM,
        description="A `config.json` is publicly served. Verify it contains no secrets or internal endpoints.",
        remediation="If this is meant for the client, ensure no privileged tokens are included. Otherwise, restrict access.",
    ),
    PathCheck(
        path="/phpinfo.php",
        finding_id="path.phpinfo_exposed",
        severity=Severity.HIGH,
        description="`phpinfo()` output is publicly reachable, disclosing PHP version, extensions, and env vars.",
        remediation="Delete the file — it's typically a debug leftover.",
    ),
    PathCheck(
        path="/server-status",
        finding_id="path.apache_status_exposed",
        severity=Severity.MEDIUM,
        description="Apache `mod_status` output is exposed, revealing internal request patterns.",
        remediation="Restrict `mod_status` to internal IPs only.",
    ),
    PathCheck(
        path="/actuator",
        finding_id="path.spring_actuator_exposed",
        severity=Severity.HIGH,
        description="Spring Boot Actuator endpoints are publicly reachable. Many expose environment, heapdump, or shutdown controls.",
        remediation="Bind Actuator to a management port on an internal network; require authentication.",
    ),
    PathCheck(
        path="/wp-admin/",
        finding_id="path.wp_admin_exposed",
        severity=Severity.INFO,
        description="WordPress admin interface reachable from the public internet.",
        remediation="Gate `/wp-admin/` behind IP allow-lists or SSO; enforce strong 2FA on all admin accounts.",
    ),
    PathCheck(
        path="/swagger-ui.html",
        finding_id="path.swagger_exposed",
        severity=Severity.LOW,
        description="Swagger UI is exposed publicly, revealing API surface and shapes.",
        remediation="Restrict Swagger to internal environments only.",
    ),
    PathCheck(
        path="/robots.txt",
        finding_id="path.robots_present",
        severity=Severity.INFO,
        description="`robots.txt` present — attackers commonly enumerate `Disallow:` entries to find hidden paths.",
        remediation="Ensure `robots.txt` does not disclose sensitive paths — it is not an access control.",
    ),
    PathCheck(
        path="/.well-known/security.txt",
        finding_id="path.security_txt_missing",
        severity=Severity.INFO,
        description="No `security.txt` published — security researchers have no defined contact channel.",
        remediation="Publish `/.well-known/security.txt` per RFC 9116 with a security contact and disclosure policy.",
    ),
]


async def _probe(client: httpx.AsyncClient, base_url: str, check: PathCheck) -> Finding | None:
    url = base_url.rstrip("/") + check.path
    try:
        r = await client.get(url)
    except httpx.HTTPError:
        return None

    if check.finding_id == "path.security_txt_missing":
        if r.status_code != 200:
            return Finding(
                id=check.finding_id,
                title="No security.txt published",
                severity=check.severity,
                category=Category.EXPOSED_PATH,
                target=url,
                description=check.description,
                remediation=check.remediation,
                references=["https://datatracker.ietf.org/doc/html/rfc9116"],
            )
        return None

    if 200 <= r.status_code < 300:
        return Finding(
            id=check.finding_id,
            title=f"Exposed path reachable: {check.path}",
            severity=check.severity,
            category=Category.EXPOSED_PATH,
            target=url,
            description=check.description,
            evidence=f"HTTP {r.status_code}, {len(r.content)} bytes",
            remediation=check.remediation,
        )
    return None


async def scan_exposed_paths(base_url: str) -> list[Finding]:
    findings: list[Finding] = []
    async with httpx.AsyncClient(
        timeout=SETTINGS.http_timeout,
        headers={"User-Agent": SETTINGS.user_agent},
        follow_redirects=False,
    ) as client:
        tasks = [_probe(client, base_url, chk) for chk in _CHECKS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Finding):
                findings.append(r)
    return findings


def scan_exposed_paths_sync(base_url: str) -> list[Finding]:
    return asyncio.run(scan_exposed_paths(base_url))
