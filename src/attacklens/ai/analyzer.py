"""Top-level AI analysis orchestrator.

Tries configured LLM providers first, falls back to rule-based summaries so
the tool always produces a coherent executive report.
"""

from __future__ import annotations

from attacklens.ai.fallback import build_rule_based_summary
from attacklens.ai.providers import call_configured_llm
from attacklens.report.models import AIAssessment, Finding


def analyze_with_ai(
    domain: str, findings: list[Finding], risk_score: int
) -> AIAssessment:
    findings_json = [f.model_dump(mode="json") for f in findings]

    result = call_configured_llm(domain, findings_json, risk_score)
    if result is not None:
        parsed, provider_tag = result
        try:
            return AIAssessment(
                executive_summary=str(parsed.get("executive_summary", "")).strip()
                or _default_summary(domain, risk_score),
                prioritized_actions=[str(a) for a in parsed.get("prioritized_actions", []) if a],
                business_impact_narrative=str(parsed.get("business_impact_narrative", "")).strip(),
                generated_by=provider_tag,
            )
        except Exception:
            pass

    parsed = build_rule_based_summary(domain, findings, risk_score)
    return AIAssessment(
        executive_summary=parsed["executive_summary"],
        prioritized_actions=parsed["prioritized_actions"],
        business_impact_narrative=parsed["business_impact_narrative"],
        generated_by="rule-based",
    )


def _default_summary(domain: str, risk_score: int) -> str:
    return f"Passive external scan of {domain} produced an overall risk score of {risk_score}/100."
