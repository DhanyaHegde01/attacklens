# AttackLens — Demo GIF / Screencast Script

Goal: three short demo assets that live at the top of `README.md`. Together they take a viewer from "what is this?" to "I could use this" in under 90 seconds of watching.

## Recording tools (macOS)

**Best all-round choice:** [Kap](https://getkap.co/) — free, records to GIF or MP4, super simple region-select.
Alternatives:
- **[LICEcap](https://www.cockos.com/licecap/)** — tiny, fast, GIF-only.
- **[asciinema](https://asciinema.org/)** + [`agg`](https://github.com/asciinema/agg) — highest-quality *terminal* GIFs (crisp text, small files). Recommended for the CLI clip below.
- macOS built-in `Cmd+Shift+5` → save as MP4 → convert with `ffmpeg` if you must.

**Sizing:** aim for 900–1100 px wide. GIFs under 5 MB render inline on GitHub; over 10 MB and GitHub silently refuses to display them.

**Output paths** (already referenced by `README.md`):

```
docs/screenshots/
  ├── cli.gif           ← Clip 1 below
  ├── dashboard.gif     ← Clip 2 below
  └── ai-summary.png    ← Clip 3 below (static screenshot)
```

---

## Prep (do this once before recording anything)

```bash
cd ~/Downloads/attacklens
source .venv/bin/activate

# Make sure everything is clean
clear
export PS1='%F{cyan}➜%f '                 # cleaner prompt for the recording (zsh)
export ATTACKLENS_HTTP_TIMEOUT=6           # faster failures if any
# Optional but recommended for Clip 2 & 3:
export OPENAI_API_KEY=sk-...               # for AI executive summary
# or
export ANTHROPIC_API_KEY=sk-ant-...
```

**Terminal:** iTerm2 or default Terminal, font size 14–16pt, dark theme (matches GitHub's default). Window ~110 columns wide.
**Browser (for Streamlit clips):** Chrome/Safari, zoom at 110%, window ~1200×800.

---

## Clip 1 — CLI (`cli.gif`) · target length 12–15s

**What it shows:** the one-command value prop. Type a domain, get a prioritized report.

### Storyboard

| Timestamp | What's on screen | What you type / do |
|-----------|-------------------|--------------------|
| 0.0–1.0s | Empty terminal, prompt visible | (nothing — quiet start) |
| 1.0–2.5s | Typing appears | Type: `attacklens scan example.com --no-ai` |
| 2.5s | Enter | Press Enter |
| 2.5–9.0s | Banner + spinner cycling through "Enumerating subdomains…", "Inspecting DNS…", "Analyzing HTTP headers…", "Probing TLS…", "Checking exposed paths…", "Scanning secrets…" | (auto — just wait) |
| 9.0–12.0s | Summary table + risk score appears; brief pause on the summary | (pause 3s — this is the money frame) |
| 12.0–15.0s | Scroll cursor once to reveal the "critical/high" details section | (arrow-down or trackpad scroll) |

### Exact command sequence

```bash
clear
attacklens scan example.com --no-ai
```

### Recording tips

- If you use asciinema:

  ```bash
  asciinema rec -c "zsh" -t "AttackLens CLI demo" cli.cast
  # perform the demo, then Ctrl+D
  agg --font-size 16 --theme monokai cli.cast cli.gif
  mv cli.gif docs/screenshots/cli.gif
  ```

- If the scan takes too long for a short GIF, replace `example.com` with a domain that returns fewer subdomains, or set `ATTACKLENS_MAX_SUBDOMAINS=10` beforehand.
- **Do not** display the OPENAI_API_KEY environment variable on screen.

---

## Clip 2 — Streamlit UI (`dashboard.gif`) · target length 20–25s

**What it shows:** the same one-command value prop, but rendered for a non-security stakeholder — cards, chart, tabs.

### Storyboard

| Timestamp | What's on screen | What you do |
|-----------|-------------------|------------|
| 0.0–2.0s | Fresh Streamlit page with sidebar empty | (nothing) |
| 2.0–4.0s | Cursor moves to sidebar → clicks the "Target domain" field, types `example.com` | Type slowly |
| 4.0–5.0s | Cursor moves to "Run scan" button | Click "Run scan" |
| 5.0–12.0s | Progress bar advances, status text cycles through each scan phase | (auto — wait) |
| 12.0–15.0s | Metric cards animate in ("Risk score", "Critical", "High", etc.) | (pause on the cards) |
| 15.0–18.0s | Click "AI analysis" tab → executive summary appears | Click "AI analysis" |
| 18.0–22.0s | Scroll down slowly through the summary + prioritized actions | Trackpad scroll |
| 22.0–25.0s | Click "Findings" tab → sortable dataframe visible | Click "Findings" |

### Setup

```bash
attacklens ui
# opens http://localhost:8501 — arrange the browser window, then start recording
```

### Recording tips

- Start recording *after* the Streamlit page has loaded. Streamlit's initial page-load spinner is ugly and distracts from the product.
- If AI summary is empty, either export an API key before launching `attacklens ui`, or drop this clip and use Clip 3 (static screenshot) instead.
- Aim for **smooth mouse movement** — jumpy cursors kill perceived polish. Use trackpad, not mouse, for smoother tracking.

---

## Clip 3 — AI executive summary (`ai-summary.png`) · static screenshot

**What it shows:** the executive summary panel *up close*. This is the single most differentiating piece of the product.

### How to capture

1. Complete a scan in the Streamlit UI on a domain that produces at least one HIGH or MEDIUM finding (`example.com` works; if you own a domain, use that for a richer report).
2. Click the "AI analysis" tab.
3. Zoom the browser to 125% so the text is readable at reduced GIF sizes.
4. `Cmd+Shift+4` → drag to select the executive-summary card + first 3 prioritized actions. Save as `docs/screenshots/ai-summary.png`.

If you don't have an LLM API key, the rule-based fallback still produces a coherent panel — capture that. Show the `Generated by: rule-based` caption at the bottom; it's an honest signal of the fallback story.

---

## Bonus — 10-second "hero" GIF for the top of the README (`hero.gif`)

Optional but high-value: a ultra-short loop of *just* the summary table appearing after a scan. Perfect for the first thing a visitor sees.

1. Record Clip 1 as above but stop the moment the summary table finishes rendering.
2. Trim the leading empty terminal (Kap has built-in trim). Loop it.
3. Save as `docs/screenshots/hero.gif`.
4. Prepend it to the README above the "Why this exists" section.

---

## After recording — commit the assets

```bash
cd ~/Downloads/attacklens
git add docs/screenshots/
git commit -m "docs: add CLI + UI demo GIFs and AI-summary screenshot"
git push
```

---

## Do / don't checklist

**Do**
- Use a dark terminal + dark browser theme (matches GitHub dark mode default).
- Show at least one HIGH or CRITICAL finding — attention lives on red.
- Keep every clip under 30 seconds. Viewers bail otherwise.
- Compress GIFs: `gifsicle -O3 --lossy=80 in.gif -o out.gif` (Homebrew: `brew install gifsicle`).

**Don't**
- Don't include your real API keys or personal domain data in the recording.
- Don't scan a company you don't own on video — even passive scans can look bad in a hiring pipeline.
- Don't record at 4K; the GIF becomes huge and GitHub won't render it.
- Don't over-narrate with text overlays; let the product speak.
