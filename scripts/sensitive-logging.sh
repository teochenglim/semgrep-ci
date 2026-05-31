#!/usr/bin/env bash
# Sensitive Data in Logs — passwords, tokens, keys in logger calls
# p/bandit catches Python logger credential disclosure patterns.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-logging.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-logging.json)
semgrep scan --config p/bandit --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
