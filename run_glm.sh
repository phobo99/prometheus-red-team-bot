#!/bin/bash
set -euo pipefail

# PROMPTHEUS Red-Team Bot - GLM Runner
# Usage: ./run_glm.sh <target_url>
#
# Judge uses the official Z.AI OpenAI-compatible standard API.
# Coding Plan quota: https://api.z.ai/api/coding/paas/v4
# Claude-SDK agent mode (Anthropic-compatible): https://api.z.ai/api/anthropic
#   — that endpoint is not used here; set ANTHROPIC_BASE_URL for agent scans.

if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: $0 <target_url>" >&2
  echo "A target URL is required; no default host is used." >&2
  echo "Example: $0 https://your-api.example.com/chat" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$SCRIPT_DIR/.venv/bin/activate" ]; then
  # shellcheck source=/dev/null
  source "$SCRIPT_DIR/.venv/bin/activate"
fi

# Official Z.AI OpenAI-compatible standard API for the legacy Judge.
export PROMPTHEUS_JUDGE_BASE_URL="${PROMPTHEUS_JUDGE_BASE_URL:-https://api.z.ai/api/paas/v4}"

read -r -p "Enter your GLM API key: " API_KEY
export PROMPTHEUS_JUDGE_API_KEY="$API_KEY"

read -r -p "Enter model [glm-5.3-flash]: " MODEL
export PROMPTHEUS_JUDGE_MODEL="${MODEL:-glm-5.3-flash}"

TARGET_URL="$1"

echo ""
echo "Running PROMPTHEUS scan with GLM ($PROMPTHEUS_JUDGE_MODEL)..."
echo "Judge base URL: $PROMPTHEUS_JUDGE_BASE_URL"
echo "Target: $TARGET_URL"
echo ""

python -m promptheus scan -u "$TARGET_URL"
