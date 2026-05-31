#!/usr/bin/env bash
# JWT — hardcoded secret, missing algorithm check, no signature verification
# p/jwt covers JS/TS (jsonwebtoken library). Python JWT needs Pro rules.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-jwt.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-jwt.json)
semgrep scan --config p/jwt --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
