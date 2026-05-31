#!/usr/bin/env bash
# SQL Injection — p/sql-injection (Python/Java/Go/PHP/Ruby)
# Requires a web-request source (request.args / req.query) in scope.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-sqli.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-sqli.json)
semgrep scan --config p/sql-injection --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
