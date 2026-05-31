#!/usr/bin/env bash
# Unsanitized Input — command injection, path traversal, SSRF, deserialization
# p/bandit covers Python; p/nodejs covers JS/TS
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-unsanitized-input.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-unsanitized-input.json)
semgrep scan --config p/bandit --config p/nodejs --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
