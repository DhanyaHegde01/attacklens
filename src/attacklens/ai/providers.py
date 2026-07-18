"""LLM provider abstractions.

Product intent: LLM analysis is a value-add, never a hard dependency.
Every provider path degrades gracefully to the rule-based fallback so a
demo without an API key still produces a coherent report.
"""

from __future__ import annotations

import json
from typing import Optional

from attacklens.config import SETTINGS
from attacklens.ai.prompts import SYSTEM_PROMPT, build_user_prompt


def _safe_parse(raw: str) -> Optional[dict]:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = raw.strip("`")
        if raw.lower().startswith("json"):
            raw = raw[4:]
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end == -1:
        return None
    try:
        return json.loads(raw[start : end + 1])
    except json.JSONDecodeError:
        return None


def call_openai(domain: str, findings: list[dict], risk_score: int) -> Optional[tuple[dict, str]]:
    if not SETTINGS.openai_api_key:
        return None
    try:
        from openai import OpenAI
    except ImportError:
        return None

    client = OpenAI(api_key=SETTINGS.openai_api_key)
    try:
        resp = client.chat.completions.create(
            model=SETTINGS.openai_model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(domain, findings, risk_score)},
            ],
            response_format={"type": "json_object"},
            temperature=0.2,
        )
        raw = resp.choices[0].message.content or ""
        parsed = _safe_parse(raw)
        if parsed:
            return parsed, f"openai:{SETTINGS.openai_model}"
    except Exception:
        return None
    return None


def call_anthropic(domain: str, findings: list[dict], risk_score: int) -> Optional[tuple[dict, str]]:
    if not SETTINGS.anthropic_api_key:
        return None
    try:
        from anthropic import Anthropic
    except ImportError:
        return None

    client = Anthropic(api_key=SETTINGS.anthropic_api_key)
    try:
        resp = client.messages.create(
            model=SETTINGS.anthropic_model,
            max_tokens=1500,
            system=SYSTEM_PROMPT,
            messages=[
                {"role": "user", "content": build_user_prompt(domain, findings, risk_score)},
            ],
        )
        raw = resp.content[0].text if resp.content else ""
        parsed = _safe_parse(raw)
        if parsed:
            return parsed, f"anthropic:{SETTINGS.anthropic_model}"
    except Exception:
        return None
    return None


def call_configured_llm(
    domain: str, findings: list[dict], risk_score: int
) -> Optional[tuple[dict, str]]:
    """Try providers in priority order. Returns (parsed_json, provider_tag) or None."""
    for fn in (call_openai, call_anthropic):
        result = fn(domain, findings, risk_score)
        if result is not None:
            return result
    return None
