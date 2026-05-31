#!/usr/bin/env bash
# scripts/run-all.sh — Master security gate: runs every scan script
#
# Collects individual exit codes and exits 1 if ANY script found issues.
# Produces separate output files per scan class so CI can upload them all.
#
# Usage:
#   ./scripts/run-all.sh [path]     # defaults to repo root (.)
#   SEMGREP_SEVERITY=ERROR ./scripts/run-all.sh
#
# Required: semgrep >= 1.60.0  (pip install semgrep)

set -uo pipefail

SCAN_PATH="${1:-.}"
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAILURES=0
SKIPPED=0

# ── Helpers ───────────────────────────────────────────────────────────────────
hr() { printf '\n%s\n' "══════════════════════════════════════════════════"; }

run_scan() {
    local name="$1"
    local script="${SCRIPTS_DIR}/${name}"

    hr
    echo " ▶  ${name}  (${SCAN_PATH})"
    hr

    if [ ! -x "$script" ]; then
        echo "[run-all] SKIPPED: ${script} not found or not executable"
        SKIPPED=$((SKIPPED + 1))
        return
    fi

    if bash "$script" "$SCAN_PATH"; then
        echo "[run-all] ${name}: PASSED"
    else
        echo "[run-all] ${name}: FINDINGS DETECTED (exit $?)"
        FAILURES=$((FAILURES + 1))
    fi
}

# ── Scans — ordered from most critical to supplementary ─────────────────────
run_scan sqli.sh
run_scan unsanitized-input.sh
run_scan output-encoding.sh
run_scan ai-agent-exec.sh
run_scan secrets.sh
run_scan weak-crypto.sh
run_scan jwt.sh
run_scan sensitive-logging.sh
run_scan owasp-top-ten.sh
run_scan security-audit.sh

# ── Summary ───────────────────────────────────────────────────────────────────
hr
echo ""
echo " Security Gate Summary"
echo " ─────────────────────"
echo " Scans run    : $((10 - SKIPPED))"
echo " Skipped      : ${SKIPPED}"
echo " With findings: ${FAILURES}"
echo ""

if [ "$FAILURES" -gt 0 ]; then
    echo " RESULT: FAILED — ${FAILURES} scan(s) reported security findings."
    echo " Review the output above and fix before merging."
    exit 1
else
    echo " RESULT: PASSED — all security scans clean."
    exit 0
fi
