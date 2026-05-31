#!/usr/bin/env bash
# OWASP Top 10 — p/owasp-top-ten (broad A01-A10 coverage)
# Covers injection, broken access, misconfig, vulnerable components, and more.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif        --output semgrep-owasp-top-ten.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast  --output gl-sast-owasp-top-ten.json)
semgrep scan --config p/owasp-top-ten --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
