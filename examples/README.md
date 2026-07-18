# Example reports

- **`sample_report.md`** — an illustrative, hand-crafted example of what a full AttackLens report looks like on a domain with a variety of findings (secret leak, header misconfigurations, DMARC gaps). Use this as a reference when reading the tool's exports.

## Generate a real report

Once you've installed AttackLens, generate a real report on any domain you own:

```bash
attacklens scan yourdomain.com --output examples/yourdomain.md --json examples/yourdomain.json
```

To also include an AI-generated executive summary, set `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` and drop the `--no-ai` flag.
