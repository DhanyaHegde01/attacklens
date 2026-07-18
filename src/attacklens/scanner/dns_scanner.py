"""DNS record inspection: A/AAAA/MX/NS/TXT, plus SPF and DMARC posture checks."""

from __future__ import annotations

import asyncio
from typing import Optional

import dns.asyncresolver
import dns.exception

from attacklens.report.models import Category, Finding, Severity


_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


async def _resolve(domain: str, rtype: str) -> list[str]:
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 5.0
        answers = await resolver.resolve(domain, rtype)
        return [r.to_text() for r in answers]
    except (dns.exception.DNSException, Exception):
        return []


def _find_spf(txt_records: list[str]) -> Optional[str]:
    for rec in txt_records:
        cleaned = rec.strip('"').lower()
        if cleaned.startswith("v=spf1"):
            return cleaned
    return None


async def _find_dmarc(domain: str) -> Optional[str]:
    records = await _resolve(f"_dmarc.{domain}", "TXT")
    for rec in records:
        cleaned = rec.strip('"').lower()
        if cleaned.startswith("v=dmarc1"):
            return cleaned
    return None


async def scan_dns(domain: str) -> list[Finding]:
    findings: list[Finding] = []
    records: dict[str, list[str]] = {}

    for rtype in _RECORD_TYPES:
        records[rtype] = await _resolve(domain, rtype)

    txt = records.get("TXT", [])
    spf = _find_spf(txt)
    dmarc = await _find_dmarc(domain)

    if spf is None:
        findings.append(
            Finding(
                id="dns.spf_missing",
                title="SPF record missing",
                severity=Severity.MEDIUM,
                category=Category.DNS,
                target=domain,
                description=(
                    "No SPF (Sender Policy Framework) record was found. "
                    "This makes it easier for attackers to spoof email from this domain."
                ),
                remediation="Publish a `v=spf1` TXT record listing your legitimate mail senders.",
                references=["https://datatracker.ietf.org/doc/html/rfc7208"],
            )
        )
    elif "+all" in spf or " all" not in spf.replace("~all", "").replace("-all", "").replace("?all", ""):
        if "+all" in spf:
            findings.append(
                Finding(
                    id="dns.spf_permissive",
                    title="SPF record is dangerously permissive (+all)",
                    severity=Severity.HIGH,
                    category=Category.DNS,
                    target=domain,
                    description="`+all` allows any host on the internet to send mail as this domain.",
                    evidence=spf[:200],
                    remediation="Change `+all` to `-all` (strict) or `~all` (soft-fail).",
                )
            )

    if dmarc is None:
        findings.append(
            Finding(
                id="dns.dmarc_missing",
                title="DMARC record missing",
                severity=Severity.MEDIUM,
                category=Category.DNS,
                target=domain,
                description=(
                    "No DMARC policy is published. Without DMARC, receiving mail servers "
                    "have no instruction on how to handle spoofed messages."
                ),
                remediation="Publish a `_dmarc.<domain>` TXT record starting with `v=DMARC1; p=none;` for observation, then tighten to `quarantine` or `reject`.",
                references=["https://datatracker.ietf.org/doc/html/rfc7489"],
            )
        )
    elif "p=none" in dmarc:
        findings.append(
            Finding(
                id="dns.dmarc_monitor_only",
                title="DMARC policy is monitor-only (p=none)",
                severity=Severity.LOW,
                category=Category.DNS,
                target=domain,
                description="DMARC is deployed but is not enforcing. Spoofed mail still reaches inboxes.",
                evidence=dmarc[:200],
                remediation="Move to `p=quarantine` or `p=reject` after monitoring alignment reports.",
            )
        )

    findings.append(
        Finding(
            id="dns.records_summary",
            title="DNS records enumerated",
            severity=Severity.INFO,
            category=Category.DNS,
            target=domain,
            description=(
                f"A={len(records['A'])}, AAAA={len(records['AAAA'])}, "
                f"MX={len(records['MX'])}, NS={len(records['NS'])}, "
                f"TXT={len(records['TXT'])}, CNAME={len(records['CNAME'])}"
            ),
            metadata={k: v for k, v in records.items()},
        )
    )

    return findings


def scan_dns_sync(domain: str) -> list[Finding]:
    return asyncio.run(scan_dns(domain))
