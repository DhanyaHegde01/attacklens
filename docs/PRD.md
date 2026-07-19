# AttackLens — Product Requirements Document

**Status:** v0.1 (initial release)
**Author:** Dhanya Vinayak Hegde
**Last updated:** 2026

---

## 1. Problem statement

Small and mid-market companies have public-facing digital assets — websites, APIs, marketing subdomains, admin panels — that grow faster than their security programs. Common failure modes include:

- Forgotten staging subdomains with weak auth.
- Expired or misconfigured TLS certificates that erode customer trust.
- Missing email-authentication records (SPF, DMARC) that make the domain trivial to spoof for phishing.
- API keys accidentally shipped in client-side JavaScript.
- `.env`, `.git/`, or `/actuator` directories exposed by a misconfigured deploy.

Each of these has been the root cause of a public incident in the last 24 months. The controls to fix them are cheap and well-known, but they require *someone to know they exist and prioritize them*.

Existing tooling is either **too technical** (nmap, nuclei, subfinder — powerful but require security expertise) or **too expensive** (enterprise ASM vendors — $50–500K/year and multi-week onboarding).

## 2. Target users

| Persona | Pain today | Value AttackLens delivers |
|---------|------------|---------------------------|
| **Startup founder / CTO** | No security team; unclear what "our attack surface" even means. | A one-command, plain-English report of public exposures with prioritized next steps. |
| **Solo security engineer at scale-up** | Drowning in tools; needs a fast baseline to hand to eng leadership. | A single URL → scannable report they can attach to a Jira ticket or a leadership update. |
| **Product / Program manager on a security team** | Needs to translate security findings into roadmap items for eng leadership. | LLM-generated executive summary + business-impact narrative built into every report. |
| **Enterprise SecOps analyst evaluating an ASM vendor** | Wants to sanity-check vendor claims on a known domain. | Rapid, transparent, open-source second opinion. |

## 3. Non-goals (v0.2)

- **Active exploitation** (SQLi, XSS payloads, fuzzing). Explicitly out of scope for legal + ethical reasons.
- **Continuous monitoring / diffing.** v1 is on-demand scanning; monitoring is a follow-up (see ROADMAP).
- **Full mobile-app scanning** (APK static analysis). Out of scope for v0.2.
- **Multi-tenant SaaS deployment.** v0.2 runs as a local CLI + local Streamlit UI.

**Shipped in v0.2 (was a v0.1 non-goal):** Software fingerprinting + CVE lookup against the NIST NVD. Currently uses keyword-based matching which is deliberately conservative (only surfaces MEDIUM+ CVSS) to keep false positives low. CPE-based exact matching is on the v0.4 roadmap.

## 4. Success criteria

**Adoption signal (public repo):**
- 100+ GitHub stars in first 6 months.
- 3+ external contributors merging non-trivial PRs.

**Product-quality signal:**
- Time from `attacklens scan example.com` to a completed report: **< 60s** for a domain with ~100 subdomains.
- False-positive rate on `secret.*` findings: **< 5%** across a corpus of 20 popular open-source sites.
- 0 crashes on the top 100 Alexa domains (unhandled exceptions).

**User-value signal:**
- 70%+ of surveyed users say the report is "actionable without follow-up questions."
- 50%+ of users share a report with a non-security stakeholder (proxy for "PM-readable").

## 5. Functional requirements

### FR-1: Domain scan
- **Input:** A single domain (`example.com`), with or without scheme.
- **Output:** A `ScanReport` containing findings, discovered subdomains, a risk score, and (optionally) an AI-generated executive summary.
- **Latency:** < 60s median on a domain with < 200 subdomains.

### FR-2: Passive-only guarantee
- All external requests must be: (a) publicly-cached data (crt.sh, public DNS), or (b) equivalent to a browser GET on a well-known path.
- No authentication attempts. No fuzzing.

### FR-3: Structured findings
- Every check emits a `Finding` object with a stable `id`, severity, category, target, description, and (where applicable) remediation and references.
- Adding a new check must not break existing consumers.

### FR-4: Multi-provider LLM analysis
- Must support OpenAI and Anthropic providers.
- Must gracefully fall back to a rule-based summary if no provider is configured or if all provider calls fail.
- LLM prompts and providers must be swappable without touching the scanner code.

### FR-5: Multi-surface UX
- CLI (`attacklens scan …`) for engineers and CI use.
- Streamlit UI (`attacklens ui`) for stakeholder demos.
- Python API (`from attacklens import scan_domain`) for library use.
- All three consume the same `ScanReport` object.

### FR-6: Exportable reports
- Markdown export (for pasting into Jira, Confluence, GitHub issues).
- JSON export (for downstream automation, SIEM, or dashboards).

## 6. Non-functional requirements

- **Runtime:** Python 3.10+. No compiled dependencies beyond standard wheels.
- **No API key required** for baseline functionality.
- **All external requests** carry a clear `User-Agent` identifying AttackLens.
- **Timeout budgets** on every external call (default 8s).
- **Test coverage:** Unit tests for scoring, secret-detection regex, header analysis, and export logic.

## 7. Key design decisions & tradeoffs

### 7.1 Passive-only scanning
**Decision:** No active exploitation, no fuzzing, no CVE probing.
**Alternative considered:** Include a `--aggressive` mode that runs nuclei templates.
**Why we chose passive:** Legally / ethically safe for anyone to run without a written engagement letter. Also forces the product to compete on *prioritization and communication*, which is the harder and more differentiated problem. Aggressive mode is deferred to v0.3.

### 7.2 Transparent, saturated risk score
**Decision:** Fixed weights per severity, saturated at 100 via `100·raw / (raw+40)`.
**Alternative considered:** ML-based scoring trained on real breach data.
**Why we chose transparent:** Security engineers reject scores they can't explain to their CISO. Simple weights let them push back and tune. Saturation prevents "100 low findings > 1 critical" pathology. ML scoring is a future exploration once we have labelled outcome data.

### 7.3 LLM is optional
**Decision:** LLM analysis is opt-in; rule-based fallback is always present.
**Alternative considered:** Require an LLM key.
**Why we chose optional:** Ensures the tool works in air-gapped environments, in CI without secrets, and for evaluators who don't want to spend API credits to try it. Also insulates the product from LLM downtime.

### 7.4 Structured findings over free text
**Decision:** Every check emits a `Finding` object with a stable `id`.
**Alternative considered:** Free-text report generation directly.
**Why we chose structured:** Enables downstream integrations (Jira, SIEM, ticket auto-creation) and allows the LLM to reason over a bounded, well-typed input.

### 7.5 Every finding ships with a remediation
**Decision:** Findings without a remediation string are treated as a bug.
**Why:** This is the single biggest gap in most open-source scanners. A finding without a remediation is a task the user has to research further; a finding *with* a remediation is a task they can execute. This is what separates a scanner from a *product*.

### 7.6 CVE lookup is opt-in and MEDIUM+
**Decision:** CVE lookup requires `--cve` (CLI) or a UI checkbox. Only CVSS ≥ 4.0 (MEDIUM+) CVEs are reported.
**Alternative considered:** On by default, report all CVEs.
**Why opt-in:** NVD rate limits mean a full CVE scan adds 30–60s per scan without an API key. The default flow should feel snappy — opt-in preserves that while still exposing the capability.
**Why MEDIUM+:** NVD keyword search over-matches — searching "nginx 1.14" returns CVEs for many unrelated nginx modules. Cutting off at MEDIUM removes most of the noise floor. CPE-based exact matching (v0.4) will let us safely lower the threshold.

## 8. Risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| False positives on secret detection erode trust. | Medium | High | Conservative regex; redact evidence in output; roadmap item to add entropy-based confirmation. |
| Users scan domains they don't own. | Low | Medium | Prominent "ethical use only" banner in CLI, UI sidebar, and README. |
| crt.sh rate-limits or goes down. | Medium | Low | Graceful degradation with `recon.crtsh_unavailable` INFO finding. Alternative sources (VirusTotal, Shodan) on roadmap. |
| LLM produces hallucinated remediations. | Medium | Medium | Prompt explicitly forbids inventing findings; system prompt is version-tracked; provider tag is displayed on every report. |
| Scan is slow on domains with 1000+ subdomains. | Low | Medium | `ATTACKLENS_MAX_SUBDOMAINS` cap; async I/O throughout; roadmap item for streaming results to the UI. |

## 9. Open questions

- Should we add a `--severity-threshold` flag to filter out INFO/LOW noise for CI use?
- Is Markdown-only export sufficient, or should we ship an HTML template for direct email/paste-to-Slack use?
- For v0.2, should the "monitoring mode" store history in SQLite, or should we push to a user-provided S3 bucket?
