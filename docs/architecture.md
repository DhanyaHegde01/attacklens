# AttackLens Architecture

## High-level flow

```
                   ┌──────────────┐
   CLI ──────────► │              │
                   │              │      ┌───────────────────┐
   Streamlit UI ─► │  scan_domain │ ───► │ scanner modules   │
                   │  (core.py)   │      │ (async, parallel) │
   Python API ───► │              │      └────────┬──────────┘
                   └──────┬───────┘               │
                          │                       │
                          │       findings[] + subdomains[]
                          │                       │
                          ▼                       ▼
                   ┌───────────────┐      ┌──────────────────┐
                   │ scoring       │      │ AI analyzer      │
                   │ (weighted +   │      │  ├─ providers    │
                   │  saturated)   │      │  │  (OpenAI,     │
                   └───────┬───────┘      │  │   Anthropic)  │
                           │              │  └─ fallback     │
                           ▼              │     (rule-based) │
                   ┌───────────────┐      └────────┬─────────┘
                   │  ScanReport   │◄──────────────┘
                   └───────┬───────┘
                           │
                           ▼
                   ┌───────────────┐
                   │ exporters     │
                   │ (md / json)   │
                   └───────────────┘
```

## Module responsibilities

| Module | Responsibility |
|--------|----------------|
| `scanner/` | Each file owns one detection category. All emit `Finding` objects. No cross-scanner imports. |
| `report/models.py` | The *contract* between scanners and downstream consumers. |
| `report/scoring.py` | Deterministic risk-score aggregation. Pure function of findings. |
| `report/exporter.py` | Serialization to Markdown / JSON. No business logic. |
| `ai/providers.py` | Isolates LLM SDKs. New provider = new function; no changes elsewhere. |
| `ai/fallback.py` | Rule-based analog of the LLM prompt. Guarantees output shape. |
| `ai/analyzer.py` | Orchestration + graceful degradation. |
| `core.py` | End-to-end pipeline. Only place that knows about *all* scanners. |
| `cli.py` | Typer + rich rendering. No business logic. |
| `app.py` | Streamlit rendering. No business logic. |
| `config.py` | Environment-driven runtime config; frozen dataclass. |

## Extension points

**Add a new scanner:**
1. Create `src/attacklens/scanner/<name>.py`
2. Export a top-level async function returning `list[Finding]`.
3. Register it in `scanner/__init__.py` and add a call in `core._run_scan`.
4. Add tests under `tests/`.

**Add a new LLM provider:**
1. Add a `call_<provider>(...)` function in `ai/providers.py` following the same signature.
2. Insert it in `call_configured_llm`'s priority list.
3. Update `.env.example` with the required env vars.

**Add a new output format:**
1. Add a function in `report/exporter.py` returning `str` or `bytes`.
2. Wire it into the CLI and the Streamlit "Export" tab.

## Concurrency model

- All I/O-bound scanners are `async` and share an `httpx.AsyncClient` per scanner.
- TLS scanning uses `asyncio.loop.run_in_executor` to keep the blocking `ssl` calls off the event loop.
- The core runs scanners sequentially at the top level for progress reporting, but each scanner internally fans out via `asyncio.gather`.
  - Rationale: within a single scanner we can bound concurrency; across scanners we prefer legible progress over the last few seconds of speedup.

## Error handling philosophy

- **Never crash the pipeline.** Any scanner failure surfaces as an INFO-severity finding, not an exception.
- **Timeouts everywhere.** Every external call has a bounded timeout.
- **LLM is fault-tolerant.** Provider errors silently fall back to the rule-based analyzer.
