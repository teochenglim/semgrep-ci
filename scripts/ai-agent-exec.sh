#!/usr/bin/env bash
# AI / LLM Agent — eval(llm_response), OWASP LLM05
# Uses the ONE custom rule in .semgrep/rules/ai-agent.yml as a tutorial example.
# No registry pack covers OWASP LLM Top 10 yet.
# Exit: 0 = clean, 1 = findings
set -euo pipefail
SCAN_PATH="${1:-.}"
[ -n "${GITHUB_ACTIONS:-}" ] && OUT=(--sarif   --output semgrep-ai-agent.sarif)
[ -n "${GITLAB_CI:-}"      ] && OUT=(--gitlab-sast --output gl-sast-ai-agent.json)
semgrep scan --config .semgrep/rules/ai-agent.yml --error "${OUT[@]+"${OUT[@]}"}" "$SCAN_PATH"
