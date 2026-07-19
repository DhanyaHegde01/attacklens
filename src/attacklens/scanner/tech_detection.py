"""Software / tech-stack fingerprinting from public HTTP responses.

Feeds `cve_scanner.py`. Runs even when CVE lookup is disabled — knowing
"the target runs nginx 1.14.0" is itself an information-disclosure finding.

Detection sources (in order of confidence):
1. `Server` response header
2. `X-Powered-By` response header
3. `<meta name="generator" content="...">` in the served HTML
4. Version-in-filename patterns in `<script src>` URLs
"""

from __future__ import annotations

import asyncio
import re
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from attacklens.config import SETTINGS
from attacklens.report.models import Category, DetectedSoftware, Finding, Severity


_SERVER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9\-_]*)(?:/([\w.\-]+))?", re.IGNORECASE)

_META_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)

_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)

_JS_LIB_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jquery", re.compile(r"jquery[-.]?(\d+(?:\.\d+){1,2})[.\-]?", re.IGNORECASE)),
    ("bootstrap", re.compile(r"bootstrap[-.]?(\d+(?:\.\d+){1,2})", re.IGNORECASE)),
    ("angular", re.compile(r"angular[-.]?(\d+(?:\.\d+){1,2})", re.IGNORECASE)),
    ("react", re.compile(r"react[-.@]?(\d+(?:\.\d+){1,2})", re.IGNORECASE)),
    ("vue", re.compile(r"vue[-.@]?(\d+(?:\.\d+){1,2})", re.IGNORECASE)),
    ("lodash", re.compile(r"lodash[-.]?(\d+(?:\.\d+){1,2})", re.IGNORECASE)),
    ("moment", re.compile(r"moment[-.]?(\d+(?:\.\d+){1,2})", re.IGNORECASE)),
]


def _parse_name_version(raw: str) -> tuple[str, Optional[str]]:
    """Parse `nginx/1.14.0` or `Apache` → (name, version)."""
    m = _SERVER_RE.match(raw.strip())
    if not m:
        return raw.strip(), None
    return m.group(1).lower(), m.group(2)


def _detect_from_meta(html: str) -> list[DetectedSoftware]:
    out: list[DetectedSoftware] = []
    for m in _META_GENERATOR_RE.finditer(html):
        content = m.group(1).strip()
        parts = content.split(None, 1)
        name = parts[0].lower()
        version: Optional[str] = None
        if len(parts) > 1:
            vm = re.search(r"(\d+(?:\.\d+){1,3})", parts[1])
            if vm:
                version = vm.group(1)
        out.append(
            DetectedSoftware(
                name=name,
                version=version,
                source="meta_generator",
                evidence=content[:120],
            )
        )
    return out


def _detect_from_scripts(html: str, base_url: str) -> list[DetectedSoftware]:
    seen: set[tuple[str, str]] = set()
    out: list[DetectedSoftware] = []
    for m in _SCRIPT_SRC_RE.finditer(html):
        src_raw = m.group(1).strip()
        if not src_raw:
            continue
        src = urljoin(base_url, src_raw)
        filename = urlparse(src).path.rsplit("/", 1)[-1].lower()
        for lib_name, pattern in _JS_LIB_PATTERNS:
            vm = pattern.search(filename)
            if vm:
                version = vm.group(1)
                key = (lib_name, version)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    DetectedSoftware(
                        name=lib_name,
                        version=version,
                        source="script_src",
                        evidence=filename[:120],
                    )
                )
    return out


def detect_software(
    response_headers: dict[str, str], html: str, base_url: str
) -> list[DetectedSoftware]:
    """Fingerprint software from a response. Pure function — no I/O."""
    headers_lower = {k.lower(): v for k, v in response_headers.items()}
    software: list[DetectedSoftware] = []

    server = headers_lower.get("server")
    if server:
        name, version = _parse_name_version(server)
        software.append(
            DetectedSoftware(
                name=name,
                version=version,
                source="server_header",
                evidence=server[:200],
            )
        )

    powered_by = headers_lower.get("x-powered-by")
    if powered_by:
        name, version = _parse_name_version(powered_by)
        software.append(
            DetectedSoftware(
                name=name,
                version=version,
                source="x_powered_by",
                evidence=powered_by[:200],
            )
        )

    if html:
        software.extend(_detect_from_meta(html))
        software.extend(_detect_from_scripts(html, base_url))

    return software


async def scan_tech(target_url: str) -> tuple[list[DetectedSoftware], list[Finding]]:
    """Fetch target, fingerprint tech stack, and emit findings.

    Returns (detected_software, findings). The software list is consumed
    by cve_scanner.py; the findings are always emitted.
    """
    findings: list[Finding] = []

    try:
        async with httpx.AsyncClient(
            timeout=SETTINGS.http_timeout,
            headers={"User-Agent": SETTINGS.user_agent},
            follow_redirects=True,
        ) as client:
            r = await client.get(target_url)
    except httpx.HTTPError:
        return [], findings

    software = detect_software(
        response_headers=dict(r.headers),
        html=r.text or "",
        base_url=target_url,
    )

    for s in software:
        version_note = f" v{s.version}" if s.version else " (version unknown)"
        finding = Finding(
            id=f"tech.detected_{s.name.replace('-', '_')}",
            title=f"Software detected: {s.name}{version_note}",
            severity=Severity.INFO if s.version else Severity.INFO,
            category=Category.TECH,
            target=target_url,
            description=(
                f"Detected via {s.source.replace('_', ' ')}. Detected software with a known "
                "version is a starting point for CVE research and version-specific attacks."
            ),
            evidence=s.evidence,
            remediation=(
                "Where possible, strip or genericise version-disclosing response headers "
                "(e.g. remove `Server` version) and keep the underlying software patched."
            ),
            metadata={"software_name": s.name, "software_version": s.version, "source": s.source},
        )
        findings.append(finding)

    return software, findings


def scan_tech_sync(target_url: str) -> tuple[list[DetectedSoftware], list[Finding]]:
    return asyncio.run(scan_tech(target_url))
