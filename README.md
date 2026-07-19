# AttackLens

[![CI](https://github.com/DhanyaHegde01/attacklens/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DhanyaHegde01/attacklens/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-47%20passing-brightgreen)](tests/)

**AI-powered external attack-surface analyzer.**

AttackLens gives a security engineer or a non-security stakeholder a scannable, prioritized view of an organization's *public* attack surface in under 60 seconds — subdomains, DNS posture, HTTP/TLS security hygiene, exposed sensitive paths, and leaked secrets in client-side JavaScript — followed by an LLM-generated executive summary that translates findings into business language.

Built end-to-end (scanner + CLI + Streamlit UI + AI analysis) as a product-thinking exercise: the goal is not just to find issues, but to make them **actionable for the humans who need to fix them**.

---

## Why this exists

Most attack-surface tools fall into one of two camps:

- **Deep security tooling** (e.g. `nmap`, `subfinder`, `nuclei`, `trufflehog`) — powerful, but you need to already be a security engineer to use them, and the raw output is not actionable for a PM or a CEO.
- **Enterprise ASM platforms** — good executive UX, but expensive, opaque, and slow to configure.

AttackLens sits in between: it uses well-known open-source techniques underneath, but produces a **stakeholder-ready report** on any domain in under a minute, using an LLM to prioritize findings and translate them into business impact. The scan is fully **passive** — no exploitation, no rate-limiting concerns, no legal ambiguity.

Product docs:
- [Product Requirements Doc (PRD)](docs/PRD.md)
- [Roadmap](docs/ROADMAP.md)
- [Metrics & success criteria](docs/METRICS.md)
- [Architecture](docs/architecture.md)

---

## Screenshots

_(Add these after you run it locally — see [demo section](#demo) below.)_

- `docs/screenshots/dashboard.png` — full report view
- `docs/screenshots/cli.png` — CLI output
- `docs/screenshots/ai-summary.png` — LLM-generated executive summary

---

## Quickstart

### Install

```bash
git clone <your-repo-url>
cd attacklens
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

### CLI

```bash
attacklens scan example.com
attacklens scan example.com --output report.md --json report.json
attacklens scan example.com --no-ai            # skip LLM, use rule-based summary
attacklens scan example.com --cve              # also look up CVEs against detected software (+30-60s)
```

### UI (Streamlit)

```bash
attacklens ui
# Opens http://localhost:8501
```

### Python

```python
from attacklens import scan_domain
from attacklens.report.exporter import to_markdown

report = scan_domain("example.com")
print(f"Risk score: {report.risk_score}/100")
for f in report.by_severity("HIGH"):
    print(f.title, "→", f.remediation)

with open("report.md", "w") as f:
    f.write(to_markdown(report))
```

### Docker

```bash
docker build -t attacklens .
docker run --rm -p 8501:8501 attacklens                       # launches UI
docker run --rm attacklens attacklens scan example.com        # CLI mode
```

---

## What AttackLens checks

| Category | Checks |
|----------|--------|
| **Recon** | Subdomain enumeration via Certificate Transparency (crt.sh) |
| **DNS** | A, AAAA, MX, NS, TXT, CNAME records; SPF and DMARC posture |
| **HTTP security headers** | HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy; information-disclosure headers (`Server`, `X-Powered-By`) |
| **TLS** | Certificate expiry, deprecated TLS versions (1.0/1.1), issuer info |
| **Exposed sensitive paths** | `.env`, `.git/config`, `.aws/credentials`, `/actuator`, `/swagger-ui.html`, `phpinfo.php`, `robots.txt`, `.well-known/security.txt`, and others |
| **Secret leaks** | Regex-based scan of homepage HTML + linked JavaScript for AWS keys, Google API keys, Stripe live keys, Slack tokens, GitHub PATs, JWTs, and private-key blocks |
| **Tech fingerprinting** | Detects software from response headers (`Server`, `X-Powered-By`), HTML `<meta name="generator">`, and versioned script filenames (jQuery, Bootstrap, React, Angular, Vue, Lodash, Moment.js) |
| **CVE lookup** | *(opt-in via `--cve`)* Queries the NIST NVD in real time for CVEs matching detected software + version; ranks by CVSS v3.1 base score and only surfaces MEDIUM-and-above |
| **AI analysis** | Executive summary, prioritized actions, business-impact narrative — OpenAI or Anthropic if configured, rule-based fallback otherwise |

---

## LLM configuration (optional)

AttackLens produces a usable report without any LLM. If you want a richer, narrative executive summary, set one of:

```bash
export OPENAI_API_KEY=sk-...
# or
export ANTHROPIC_API_KEY=sk-ant-...
```

The scan will detect the configured provider automatically. See `.env.example` for all options.

## NVD CVE lookup (optional)

CVE lookup uses the NIST NVD REST API. Without an API key, NVD rate-limits to 5 requests per 30-second window, so a single scan takes 30–60s extra. Grab a free key from [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) and export it to unlock the higher limit (50 req/30s):

```bash
export NVD_API_KEY=your-key-here
attacklens scan example.com --cve
```

---

## Ethics & responsible use

AttackLens performs **passive external reconnaissance only**:

- Subdomain data comes from public Certificate Transparency logs.
- DNS lookups query only your local resolver.
- HTTP requests use the same public URLs any user's browser would fetch.
- No authentication is attempted; no exploits are run.

Nonetheless: **only scan domains you own or have explicit permission to test.** Automated scanning of third-party infrastructure without authorization may violate their terms of service or your local laws. When in doubt, don't scan.

---

## Development

```bash
pip install -e ".[dev,ai]"
pytest                          # run tests
attacklens scan example.com     # smoke test
```

### Project layout

```
attacklens/
├── src/attacklens/
│   ├── scanner/       # each check module emits Finding objects
│   ├── ai/            # LLM provider abstraction + rule-based fallback
│   ├── report/        # models, scoring, exporters
│   ├── core.py        # end-to-end orchestration
│   ├── cli.py         # Typer CLI
│   └── app.py         # Streamlit UI
├── tests/
├── docs/              # PRD, roadmap, metrics, architecture
└── examples/          # sample reports
```

---

## Design decisions worth calling out

A few choices reflect deliberate product tradeoffs:

1. **Passive only.** Deliberately excluded fuzzing, brute-forcing, and CVE probing. Keeps the tool legally / ethically safe as a demoable project, and forces a focus on the harder problem: prioritization and communication.
2. **Explainable, weighted risk score, saturated at 100.** Security teams distrust opaque scores; a transparent formula lets them push back and iterate. Saturation prevents a domain with many low-severity findings from unfairly dominating one with a single critical.
3. **LLM is optional.** The rule-based fallback always produces a coherent report. This keeps the product usable in air-gapped environments and prevents the LLM from becoming a hard dependency.
4. **Findings are structured, not free text.** All checks emit `Finding` objects with a stable ID. This means downstream consumers (dashboards, ticket integrations, SIEM feeds) don't break as we add coverage.
5. **Every finding ships with a remediation string.** A finding without a remediation is a bug, not a feature. This is what separates a scanner from a *product*.

See [`docs/PRD.md`](docs/PRD.md) for the full rationale.

---

## License

MIT — see `LICENSE`.
