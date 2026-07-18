#!/bin/bash
# One-shot script to publish AttackLens to your GitHub account.
#
# Usage:
#   cd ~/Downloads/attacklens
#   bash push_to_github.sh
#
# This script will:
#   1. Initialize a local git repo (if not already)
#   2. Install GitHub CLI (`gh`) via Homebrew if missing
#   3. Prompt you to log in to GitHub (one-time browser flow)
#   4. Create the public repo `attacklens` on your account
#   5. Push everything and set upstream tracking
#
# Idempotent: safe to re-run.

set -euo pipefail

REPO_NAME="attacklens"
GH_USER="DhanyaHegde01"
DESCRIPTION="AI-powered external attack-surface analyzer. Passive recon + LLM-driven risk prioritization."

cd "$(dirname "$0")"

echo "==> Working directory: $(pwd)"

# --- 1. Git identity ------------------------------------------------------
if [[ -z "$(git config --global user.email 2>/dev/null || true)" ]]; then
  echo "==> Setting git identity (global) — feel free to change later"
  git config --global user.email "dhanyavhegde01@gmail.com"
  git config --global user.name "Dhanya Hegde"
fi

# --- 2. Local repo init ---------------------------------------------------
if [[ ! -d .git ]]; then
  echo "==> Initializing local git repo"
  git init -b main
fi

# --- 3. Stage + commit ----------------------------------------------------
git add .
if git diff --cached --quiet; then
  echo "==> Nothing to commit (already committed)"
else
  echo "==> Creating commit"
  git commit -m "Initial commit: AttackLens v0.1.0

AI-powered external attack-surface analyzer with LLM-driven risk prioritization.

Includes:
- Six passive scanner modules (subdomain via crt.sh, DNS/SPF/DMARC, HTTP security
  headers, TLS certificate posture, exposed sensitive paths, secret-leak detection
  in client-side JS)
- Multi-provider AI analysis (OpenAI, Anthropic) with rule-based fallback
- CLI (Typer + Rich), Streamlit UI, and Python API — all sharing one ScanReport
- Weighted, saturated risk scoring (0-100)
- Markdown + JSON exporters
- 23 unit tests (all passing)
- Dockerfile, PRD, roadmap, metrics doc, architecture doc, demo script
"
fi

# --- 4. gh CLI ------------------------------------------------------------
if ! command -v gh &>/dev/null; then
  if command -v brew &>/dev/null; then
    echo "==> Installing GitHub CLI via Homebrew (one-time)"
    brew install gh
  else
    echo "!! Homebrew not found. Install gh manually from https://cli.github.com/ and re-run."
    exit 1
  fi
fi

# --- 5. Auth --------------------------------------------------------------
if ! gh auth status &>/dev/null; then
  echo "==> Authenticating with GitHub (browser will open)"
  gh auth login --hostname github.com --git-protocol https --web
fi

# --- 6. Create repo (if it does not already exist) ------------------------
if ! gh repo view "${GH_USER}/${REPO_NAME}" &>/dev/null; then
  echo "==> Creating repo ${GH_USER}/${REPO_NAME} on GitHub"
  gh repo create "${REPO_NAME}" \
    --public \
    --description "${DESCRIPTION}" \
    --source=. \
    --remote=origin \
    --push
else
  echo "==> Repo ${GH_USER}/${REPO_NAME} already exists; ensuring remote is set + pushing"
  if ! git remote get-url origin &>/dev/null; then
    git remote add origin "https://github.com/${GH_USER}/${REPO_NAME}.git"
  fi
  git branch -M main
  git push -u origin main
fi

echo ""
echo "==> Done!"
echo "    Repo: https://github.com/${GH_USER}/${REPO_NAME}"
echo ""
echo "Next steps:"
echo "  - Add topics on GitHub: cybersecurity, attack-surface, llm, streamlit, python"
echo "  - Enable Discussions in repo settings (optional, invites feedback)"
echo "  - Record demo GIFs following docs/DEMO_SCRIPT.md and commit under docs/screenshots/"
