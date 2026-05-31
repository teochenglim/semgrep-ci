#!/usr/bin/env bash
# Output Encoding / XSS — innerHTML, dangerouslySetInnerHTML, document.write
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-xss.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-xss.json)
semgrep scan --config p/xss --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
