"""Prompts for LLM-driven risk analysis.

Kept in a separate module so prompts can be A/B'd and version-tracked
without touching orchestration code.
"""

from __future__ import annotations

import json

SYSTEM_PROMPT = """You are a senior security engineer producing an executive
risk summary for a business audience (CISO, product leadership).

You are given a JSON list of security findings from an automated external
attack-surface scan. You must:

1. Write a concise executive summary (3-5 sentences).
2. Produce a prioritized list of 3-7 concrete actions, ordered by impact.
3. Write a 2-3 sentence "business impact" narrative that explains risk in
   terms a non-security executive would care about (revenue, brand, compliance).

Rules:
- Do NOT invent findings that are not in the input.
- Do NOT recommend paid tools or commercial products.
- Prefer specific, cheap-to-implement remediations first.
- If findings are empty, say so cleanly and note this is a passive scan only.
- Output STRICTLY valid JSON matching the schema below. No markdown fences, no prose outside JSON.

Schema:
{
  "executive_summary": string,
  "prioritized_actions": [string, ...],
  "business_impact_narrative": string
}
"""


def build_user_prompt(domain: str, findings_json: list[dict], risk_score: int) -> str:
    payload = {
        "domain": domain,
        "risk_score": risk_score,
        "findings": findings_json,
    }
    return (
        f"Scan target: {domain}\n"
        f"Overall risk score (0-100): {risk_score}\n\n"
        f"Findings JSON:\n```json\n{json.dumps(payload, indent=2)}\n```\n"
    )
