#!/usr/bin/env bash
# Hardcoded Secrets — API keys, tokens, credentials in source
# p/secrets detects patterns; Semgrep Pro validates them against live APIs.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-secrets.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-secrets.json)
semgrep scan --config p/secrets --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
