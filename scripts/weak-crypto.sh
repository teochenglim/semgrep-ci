#!/usr/bin/env bash
# Weak Cryptography — MD5/SHA1, random.random(), ssl.CERT_NONE, verify=False
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-weak-crypto.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-weak-crypto.json)
semgrep scan --config p/bandit --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
