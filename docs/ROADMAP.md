# AttackLens Roadmap

Prioritized by expected user impact vs implementation cost. Each item lists the target release and the concrete acceptance criteria that would let us ship it.

---

## v0.1 — Foundation (shipped)

- Passive subdomain enumeration via crt.sh
- DNS posture checks (SPF, DMARC, records summary)
- HTTP security-header inspection
- TLS certificate posture
- Common exposed-path checks
- Regex-based secret-leak detection in HTML + JS
- Weighted, saturated risk score
- Multi-provider AI executive summary + rule-based fallback
- CLI + Streamlit UI + Python API
- Markdown + JSON export

---

## v0.2 — Software fingerprinting + CVE lookup (shipped)

**Shipped early from the v0.3 roadmap based on user feedback that "detects vulnerabilities" was the top ambiguity to resolve.**

- Tech stack fingerprinting from `Server` / `X-Powered-By` headers, HTML `<meta name="generator">`, and versioned script filenames (jQuery, Bootstrap, React, Angular, Vue, Lodash, Moment.js)
- Real-time CVE lookup against the NIST NVD REST API, opt-in via `--cve` flag / UI checkbox
- CVSS v3.1 → severity mapping (with v3.0 / v2 fallback)
- Rate-limited to respect NVD limits (5/30s without key, 50/30s with `NVD_API_KEY`)
- Reports only MEDIUM-and-above CVEs by default to keep the report actionable

---

## v0.3 — Actionable Monitoring _(next)_

**Theme:** turn one-shot scans into continuous visibility.

| Feature | Why it matters | Acceptance |
|---------|----------------|------------|
| **Baseline + diff scans** | Users care about *changes* — a new subdomain, a header that regressed. | `attacklens diff old.json new.json` produces a clean "added / removed / changed" report. |
| **Scheduled scan (cron)** | Ops teams want daily/weekly runs, not manual triggers. | Docker-compose service that runs a scan on a cron schedule and writes reports to disk. |
| **Slack + email digest** | Weekly delta pushed to a channel is the highest-signal SecOps update. | Webhook posts a summary block with score delta and net-new findings. |
| **Alert thresholds** | Wake me up only if a critical/high finding appears. | Per-severity `--alert-on` flag on the CLI. |

---

## v0.4 — Deeper Detection

**Theme:** raise finding coverage and confidence.

| Feature | Why it matters | Acceptance |
|---------|----------------|------------|
| **Entropy-based secret confirmation** | Reduce false-positive rate on `secret.*` findings below 2%. | Regex hit + Shannon entropy > threshold before flagging. |
| **CPE-based CVE matching** | Reduce CVE false positives (keyword search overmatches — e.g. `nginx 1.14` matches CVEs for unrelated nginx modules). | Construct proper CPE 2.3 URIs; use NVD `cpeName` param; parse `configurations.nodes` to confirm version applicability. |
| **`security.txt` linting** | Present-but-broken security.txt is worse than missing. | Parse per RFC 9116; flag missing `Contact` / stale `Expires`. |
| **Additional subdomain sources** | crt.sh has gaps; adding sources meaningfully improves coverage. | Merge results from `dnsdumpster` + optional Shodan (API-key gated). |
| **Wayback Machine endpoint discovery** | Historical endpoints often still resolve and are forgotten. | Query `web.archive.org/cdx` for unique paths, probe for live 200s. |

---

## v0.5 — Enterprise Report UX

**Theme:** make reports credible in a boardroom.

| Feature | Why it matters | Acceptance |
|---------|----------------|------------|
| **PDF export** | PMs, CISOs, and auditors want a PDF. | `attacklens scan example.com --pdf report.pdf` produces a branded PDF. |
| **Comparison across peer domains** | "Are we better/worse than our competitors?" is a top exec question. | `attacklens compare mycompany.com competitor.com` produces side-by-side scorecards. |
| **Custom branding** | Consultants want their own logo/name on reports. | Optional `--brand-config brand.yaml` for the UI and exports. |

---

## v0.6 — Integrations

**Theme:** meet users in the tools they already use.

| Feature | Why it matters | Acceptance |
|---------|----------------|------------|
| **Jira integration** | Auto-open tickets for critical/high findings. | Config-driven mapping of severity → project + priority. |
| **GitHub Action** | Run AttackLens on PRs that touch infra config. | Published action + workflow-file example. |
| **Splunk / SignalFx HEC** | Push structured findings into existing SIEM. | Structured JSON emit with correlatable IDs. |
| **MCP server** | Let Claude / Cursor query scans conversationally. | `attacklens mcp` starts an MCP server exposing scan + query tools. |

---

## Explorations (unranked)

- Passive dependency-graph analysis for third-party JS (aligns with SVigil).
- Public paste-site + GitHub scanning for leaked credentials tied to the scanned domain (aligns with XVigil).
- Mobile-first assessment mode (scan the mobile web variant of a domain).
- Team dashboard SaaS (multi-tenant hosted version — separate business decision).

---

## What we've explicitly said "no" to (for now)

- **Active exploitation / fuzzing.** Ethical + legal complexity. Would fork the product's positioning.
- **Full commercial ASM parity.** Different market. We win on developer ergonomics and prioritization UX, not surface breadth.
- **Building our own LLM.** We're an application-layer product; provider abstraction is enough.
