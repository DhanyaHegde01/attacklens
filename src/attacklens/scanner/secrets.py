"""Regex-based secret-leak detection in HTML and JS assets.

Patterns are intentionally conservative to keep false-positive rates low —
this is a *product* decision. In a scan report shown to non-security users,
each false positive costs credibility. We prefer to miss a novel token
format than to flag "GITHUB_" comments as leaks.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urljoin

import httpx

from attacklens.config import SETTINGS
from attacklens.report.models import Category, Finding, Severity


@dataclass(frozen=True)
class SecretPattern:
    name: str
    finding_id: str
    regex: re.Pattern[str]
    severity: Severity
    description: str


PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="AWS Access Key ID",
        finding_id="secret.aws_access_key",
        regex=re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        severity=Severity.CRITICAL,
        description="Looks like an AWS access key ID embedded in client-side code.",
    ),
    SecretPattern(
        name="Google API Key",
        finding_id="secret.google_api_key",
        regex=re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        severity=Severity.HIGH,
        description="Google API key found in client-side code. If unrestricted, attackers can abuse quota / billing.",
    ),
    SecretPattern(
        name="Stripe Live Secret Key",
        finding_id="secret.stripe_live",
        regex=re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        severity=Severity.CRITICAL,
        description="Stripe **live** secret key exposed. Immediate revocation required.",
    ),
    SecretPattern(
        name="Slack Token",
        finding_id="secret.slack_token",
        regex=re.compile(r"\bxox[abpsr]-[0-9]{10,}-[0-9]{10,}-[0-9a-zA-Z]{24,}\b"),
        severity=Severity.HIGH,
        description="Slack token exposed. Rotate and audit workspace activity.",
    ),
    SecretPattern(
        name="GitHub Personal Access Token",
        finding_id="secret.github_pat",
        regex=re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
        severity=Severity.CRITICAL,
        description="GitHub personal access token exposed. Rotate immediately and audit repo activity.",
    ),
    SecretPattern(
        name="GitHub Fine-Grained PAT",
        finding_id="secret.github_fine_grained",
        regex=re.compile(r"\bgithub_pat_[0-9A-Za-z_]{80,}\b"),
        severity=Severity.CRITICAL,
        description="Fine-grained GitHub PAT exposed.",
    ),
    SecretPattern(
        name="JWT",
        finding_id="secret.jwt",
        regex=re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        severity=Severity.MEDIUM,
        description="Looks like a JWT in client-side code. Verify it is not a long-lived privileged token.",
    ),
    SecretPattern(
        name="Private Key Block",
        finding_id="secret.private_key",
        regex=re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="Private-key material exposed. Rotate the key pair immediately.",
    ),
]

_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)


def _redact(match: str) -> str:
    if len(match) <= 8:
        return "***"
    return f"{match[:4]}...{match[-2:]}"


def scan_content_for_secrets(url: str, content: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for pat in PATTERNS:
        for m in pat.regex.finditer(content):
            token = m.group(0)
            key = (pat.finding_id, token)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    id=pat.finding_id,
                    title=f"Possible {pat.name} in client-side code",
                    severity=pat.severity,
                    category=Category.SECRET_LEAK,
                    target=url,
                    description=pat.description,
                    evidence=_redact(token),
                    remediation="Rotate the exposed secret and move server-side. Never ship privileged credentials in client-side bundles.",
                )
            )
    return findings


async def _fetch_text(client: httpx.AsyncClient, url: str) -> str | None:
    try:
        r = await client.get(url)
        if r.status_code == 200 and r.headers.get("content-type", "").split(";")[0].strip() in (
            "text/html",
            "application/javascript",
            "text/javascript",
            "application/x-javascript",
            "text/plain",
            "application/json",
        ):
            return r.text
        if r.status_code == 200 and url.endswith((".js", ".mjs", ".json", ".html")):
            return r.text
    except httpx.HTTPError:
        return None
    return None


def _extract_script_srcs(html: str, base_url: str) -> list[str]:
    urls: list[str] = []
    for m in _SCRIPT_SRC_RE.finditer(html):
        src = m.group(1).strip()
        if not src:
            continue
        urls.append(urljoin(base_url, src))
    return urls


async def scan_secrets(base_url: str) -> list[Finding]:
    findings: list[Finding] = []
    async with httpx.AsyncClient(
        timeout=SETTINGS.http_timeout,
        headers={"User-Agent": SETTINGS.user_agent},
        follow_redirects=True,
    ) as client:
        html = await _fetch_text(client, base_url)
        if not html:
            return findings

        findings.extend(scan_content_for_secrets(base_url, html))

        js_urls = _extract_script_srcs(html, base_url)[: SETTINGS.max_js_files]
        js_urls = [u for u in js_urls if u.startswith(("http://", "https://"))]

        tasks = [_fetch_text(client, u) for u in js_urls]
        js_bodies = await asyncio.gather(*tasks, return_exceptions=True)

        for url, body in zip(js_urls, js_bodies):
            if isinstance(body, str) and body:
                findings.extend(scan_content_for_secrets(url, body))

    return findings


def scan_secrets_sync(base_url: str) -> list[Finding]:
    return asyncio.run(scan_secrets(base_url))
