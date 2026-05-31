#!/usr/bin/env bash
# Security Audit — p/security-audit (broad high-confidence security rules)
# Complements owasp-top-ten with additional patterns across many languages.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif        --output semgrep-security-audit.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast  --output gl-sast-security-audit.json)
semgrep scan --config p/security-audit --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
