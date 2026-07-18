# AttackLens — Metrics & Success Criteria

This doc defines *how* we know AttackLens is working — as a product, not just as a piece of code. Each metric is paired with a target and how we'd instrument it.

---

## North-star metric

**Weekly Active Domains scanned** — a domain is "active" if it was scanned in the last 7 days by a distinct user. This captures both individual use (a founder scanning their own site) and team use (a security engineer scanning their asset inventory).

*Why not just "scans/week":* raw scan count is inflatable by CI loops and doesn't reflect meaningful adoption.

---

## Product-quality metrics

| Metric | Target | Rationale | Instrumentation |
|--------|--------|-----------|-----------------|
| **Median scan latency** | < 60 seconds | Longer than that and users abandon before results appear. | `ScanMeta.duration_seconds` — log to structured telemetry (opt-in). |
| **p95 scan latency** | < 180 seconds | Bounds tail latency for large surfaces. | Same. |
| **Crash-free scan rate** | > 99.5% | Unhandled exceptions kill trust immediately. | Wrap `scan_domain` in top-level try/except; count success vs failure. |
| **False-positive rate on `secret.*` findings** | < 5% | Above this and users stop trusting the whole report. | Curated eval set of 20 open-source domains with known-clean JS; run weekly. |
| **AI-summary quality (human-rated)** | ≥ 4/5 on a 5-point Likert | Executive summary is the top-of-funnel value. | Monthly sample of 30 reports, rated by author + one external reviewer. |

## Adoption metrics

| Metric | Target (6 months post-launch) | Rationale |
|--------|-------------------------------|-----------|
| **GitHub stars** | 100+ | Proxy for organic discovery. |
| **Weekly Active Domains** | 50+ | Real usage, not just curiosity. |
| **External contributors (merged PRs)** | 3+ | Signal that others see it as worth investing in. |
| **Reports exported to Markdown** | ≥ 30% of scans | Proxy for "shared with someone else." |

## Product-fit metrics (user survey, quarterly)

| Question | Target |
|----------|--------|
| "This report was actionable without follow-up questions." (agree / disagree) | > 70% agree |
| "I shared or plan to share this report with a non-security stakeholder." | > 50% yes |
| "How likely are you to recommend AttackLens to a peer?" (NPS) | > 30 |
| "What single thing would you change?" (free text) | Feeds roadmap prioritization |

---

## Guardrail metrics (things we don't want to break)

| Metric | Trigger threshold | Response |
|--------|-------------------|----------|
| **External-request volume per scan** | > 200 requests | Investigate — we may be being noisy on the target. |
| **Scanner-emitted errors caught by fallback** | > 5% of runs | Investigate root cause; degrade only for the truly unavailable dependency. |
| **LLM cost per scan** | > $0.05 with default model | Add prompt trimming / batching. |

---

## How this ties to the roadmap

- If **scan latency** regresses in v0.2 due to diff logic, block the release until fixed.
- If **false-positive rate** on secrets stays above 5% after v0.3, delay pushing new secret patterns and instead focus on entropy validation.
- If **Weekly Active Domains** doesn't cross 50 by month 6, the top hypothesis is *distribution*, not *product* — invest in a Show-HN, a Twitter thread, and integration writeups over shipping new checks.
