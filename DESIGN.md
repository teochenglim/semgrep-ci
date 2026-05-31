# AI DevSecOps Tutorial — Semgrep Security Gate

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a self-contained tutorial repository that teaches developers how to use Semgrep OSS as an automated security gate in CI/CD pipelines (GitHub Actions + GitLab CI) and as a pre-commit hook, covering the most common vulnerability classes including AI/LLM-specific risks.

**Architecture:** Rules-as-code in `.semgrep/rules/`, bash scripts as stand-alone scanners for each vulnerability class, CI configs for both GitHub and GitLab, and intentionally vulnerable + fixed example files so developers can see findings → fixes in action.

**Tech Stack:** Semgrep OSS CLI (free), Bash, YAML (Semgrep rules), Python/JS/Java example targets, GitHub Actions, GitLab CI, pre-commit framework.

---

## 1. Research Summary: Full Semgrep OSS Rule Catalogue

### 1.1 Tier Overview

| Tier | Cost | Rules | Analysis |
|---|---|---|---|
| Community (OSS) | Free (CLI) | 2,800+ community rules | Single-file, single-function taint |
| Team | $35/contributor/month | 20,000+ Pro rules | Cross-file, cross-function taint |
| Enterprise | Custom | All Pro + compliance | SCA reachability, Secrets validation, SSO |

### 1.2 Free OSS Rule Packs (used in this tutorial)

All packs below work with `semgrep --config <pack>` without login.

| Pack | Command | Coverage |
|---|---|---|
| OWASP Top 10 | `p/owasp-top-ten` | Broad OWASP A01-A10 |
| SQL Injection | `p/sql-injection` | SQLi across Django, SQLAlchemy, raw SQL |
| XSS | `p/xss` | Reflected, stored, DOM-based |
| Secrets | `p/secrets` | Hardcoded API keys, passwords, tokens |
| Command Injection | `p/command-injection` | subprocess, os.system, exec, shell=True |
| OWASP Node.js | `p/nodejs` | Express, Node.js security |
| Bandit (Python) | `p/bandit` | Python-specific security patterns |
| Flask | `p/flask` | Flask framework issues |
| Django | `p/django` | Django ORM, CSRF, settings |
| Spring | `p/spring` | Java Spring framework |
| ESLint Security | `p/eslint-plugin-security` | JavaScript security |
| React | `p/react` | React-specific XSS, dangerous patterns |
| Insecure Transport | `p/insecure-transport` | HTTP instead of HTTPS, weak TLS |
| JWT | `p/jwt` | JWT none algorithm, weak secrets |

### 1.3 Vulnerability Classes Covered in This Tutorial

#### Class 1: SQL Injection (sqli)
- **What:** User input concatenated into SQL strings without parameterization
- **Semgrep tactic:** Taint source (request param) → sink (cursor.execute, db.query, raw SQL)
- **Languages:** Python (Django, SQLAlchemy, psycopg2), Node.js (mysql, pg, sequelize), Java (JDBC)
- **Script:** `scripts/sqli.sh`
- **OSS pack:** `p/sql-injection`

#### Class 2: Unsanitized Input Functions
- **What:** User-controlled data reaching dangerous sinks without validation
- **Sub-patterns:**
  - Command injection — `os.system(user_input)`, `subprocess(shell=True)`, `` exec(`${input}`) ``
  - Path traversal — `open(f"/data/{user_input}")`, `fs.readFile(userPath)`
  - Template injection (SSTI) — `render_template_string(user_input)` in Jinja2, Twig, Pebble
  - XML External Entities (XXE) — `lxml.etree.fromstring()` without `resolve_entities=False`
  - SSRF — user-controlled URL passed to `requests.get()`, `fetch()`, `HttpClient`
  - Deserialization — `pickle.loads(user_data)`, `yaml.load()` without Loader, `ObjectInputStream`
  - Open Redirect — `redirect(request.args.get('next'))` without allowlist
  - ReDoS — catastrophic regex on user input
- **Script:** `scripts/unsanitized-input.sh`
- **OSS packs:** `p/bandit`, `p/command-injection`, `p/owasp-top-ten`

#### Class 3: Output Sanitization (Frontend / XSS Prevention)
- **What:** User-supplied data rendered into HTML/DOM without escaping
- **Sub-patterns:**
  - Reflected XSS — `res.send(req.query.q)` without encode
  - DOM XSS — `element.innerHTML = userInput`, `document.write()`
  - React dangerous — `dangerouslySetInnerHTML={{ __html: userInput }}`
  - Vue v-html — `<div v-html="userInput">`
  - Angular `[innerHTML]` bypass — `bypassSecurityTrustHtml()`
  - Stored XSS via template — Jinja2/Twig `{{ user_data | safe }}` with user content
  - CSP bypass patterns — nonce leakage, unsafe-inline
  - Missing `HttpOnly` / `Secure` cookie flags
  - Missing `Content-Type` / `X-Content-Type-Options` headers
- **Script:** `scripts/output-encoding.sh`
- **OSS packs:** `p/xss`, `p/react`, `p/eslint-plugin-security`

#### Class 4: AI Agent Skill / Tool Execution
- **What:** LLM-generated output or agent tool calls executed without validation — the AI DevSecOps-specific class
- **OWASP LLM Top 10 (2025) mapping:**

| OWASP LLM ID | Vulnerability | Semgrep Detection Pattern |
|---|---|---|
| LLM01 | Prompt Injection | User input reaching LLM system prompt construction without segregation |
| LLM02 | Sensitive Info Disclosure | PII / secrets included in LLM context payload |
| LLM05 | Improper Output Handling | `eval(llm_response)`, `exec(llm_code)`, `subprocess(llm_cmd)` |
| LLM06 | Excessive Agency | Tool/function calls without human-in-the-loop gate, unrestricted `allow_dangerous_code=True` |
| LLM07 | System Prompt Leakage | System prompt exposed in user-visible response without filtering |

- **Sub-patterns:**
  - `eval()` / `exec()` on LLM response string
  - `subprocess.run(llm_output)` or `os.system(llm_output)`
  - LangChain `PythonREPLTool` without sandbox
  - LangChain `allow_dangerous_deserialization=True` or `allow_dangerous_code=True`
  - OpenAI/Anthropic API calls with unfiltered `user_message` as system prompt
  - Unvalidated function tool call arguments passed to dangerous sinks
  - Prompt construction via f-string concatenation: `f"System: {system_prompt}\nUser: {user_input}"`
  - Missing output content filtering before rendering to user (HTML injection via LLM)
- **Script:** `scripts/ai-agent-exec.sh`
- **OSS pack:** Custom rules in `.semgrep/rules/ai-agent.yml`

#### Class 5: Hardcoded Secrets & Credentials
- **What:** API keys, passwords, tokens committed to source control
- **Sub-patterns:** AWS keys, Anthropic/OpenAI keys, database passwords, JWT secrets, private keys
- **Script:** `scripts/secrets.sh`
- **OSS pack:** `p/secrets`

#### Class 6: Weak Cryptography
- **What:** Insecure algorithms, insufficient key lengths, predictable randomness
- **Sub-patterns:**
  - MD5 / SHA1 for security purposes
  - `random.random()` for secrets/tokens instead of `secrets` module
  - DES / RC4 / ECB mode AES
  - Hardcoded IV / salt
  - `ssl.CERT_NONE`, `verify=False` in HTTP
- **Script:** `scripts/weak-crypto.sh`
- **OSS pack:** `p/bandit`, `p/insecure-transport`

#### Class 7: JWT Vulnerabilities
- **What:** Misconfigured JSON Web Token validation
- **Sub-patterns:**
  - `algorithm="none"` or no algorithm verification
  - Hardcoded JWT secret
  - Missing `exp` claim verification
  - Accepting RS256 as HS256 (algorithm confusion)
- **Script:** `scripts/jwt.sh`
- **OSS pack:** `p/jwt`

#### Class 8: Insecure Deserialization
- **What:** Untrusted data deserialized into live objects
- **Sub-patterns:** Python `pickle.loads`, `yaml.load()` without `SafeLoader`, Java `ObjectInputStream`, PHP `unserialize`
- **Folded into:** `scripts/unsanitized-input.sh`

#### Class 9: Sensitive Data in Logs
- **What:** Passwords, tokens, PII written to log files/stdout
- **Sub-patterns:** `logger.info(password)`, `console.log(req.headers.authorization)`
- **Script:** `scripts/sensitive-logging.sh`
- **OSS pack:** Custom rules in `.semgrep/rules/logging.yml`

#### Class 10: Prototype Pollution (JavaScript)
- **What:** User-controlled keys used to set object properties without `__proto__` filtering
- **Script:** `scripts/prototype-pollution.sh`
- **OSS pack:** `p/eslint-plugin-security`, `p/nodejs`

---

## 2. Repository Structure

```
semgrep-ci/
├── DESIGN.md                          # This file
├── README.md                          # Tutorial entry point
│
├── .semgrep/
│   ├── semgrep.yml                    # Master config (references all rule packs + custom)
│   └── rules/
│       ├── ai-agent.yml               # Custom OWASP LLM Top 10 rules
│       ├── logging.yml                # Sensitive data in logs
│       └── output-encoding.yml        # Custom output encoding rules
│
├── .github/
│   └── workflows/
│       └── semgrep.yml                # GitHub Actions CI workflow
│
├── .gitlab-ci.yml                     # GitLab CI pipeline
│
├── .pre-commit-config.yaml            # Pre-commit hook config
│
├── scripts/
│   ├── run-all.sh                     # Master runner — calls all scripts
│   ├── sqli.sh                        # SQL injection scan
│   ├── unsanitized-input.sh           # Command inj, path traversal, SSRF, XXE, SSTI
│   ├── output-encoding.sh             # XSS, missing headers, output sanitization
│   ├── ai-agent-exec.sh               # AI/LLM agent execution risks
│   ├── secrets.sh                     # Hardcoded secrets
│   ├── weak-crypto.sh                 # Weak algorithms, insecure random
│   ├── jwt.sh                         # JWT vulnerabilities
│   ├── sensitive-logging.sh           # Sensitive data in logs
│   └── prototype-pollution.sh         # JS prototype pollution
│
└── examples/
    ├── python/
    │   ├── vuln_sqli.py               # Vulnerable: raw SQL concat
    │   ├── fixed_sqli.py              # Fixed: parameterized query
    │   ├── vuln_cmd_injection.py      # Vulnerable: shell=True + user input
    │   ├── fixed_cmd_injection.py     # Fixed: subprocess list args
    │   ├── vuln_ai_agent.py           # Vulnerable: eval(llm_response)
    │   └── fixed_ai_agent.py          # Fixed: validated tool dispatch
    ├── javascript/
    │   ├── vuln_xss.js                # Vulnerable: innerHTML = req.query
    │   ├── fixed_xss.js               # Fixed: textContent + DOMPurify
    │   ├── vuln_prototype.js          # Vulnerable: obj[userKey] = userVal
    │   └── fixed_prototype.js         # Fixed: hasOwnProperty guard
    └── java/
        ├── VulnSQLi.java              # Vulnerable: Statement.execute(concat)
        └── FixedSQLi.java             # Fixed: PreparedStatement
```

---

## 3. CI/CD Architecture

### 3.1 GitHub Actions (`.github/workflows/semgrep.yml`)

```
Trigger: push / pull_request → any branch
         (also manual dispatch)
Runner:  ubuntu-latest
Steps:
  1. checkout
  2. semgrep scan --config .semgrep/semgrep.yml
               --sarif --output semgrep.sarif
  3. Upload SARIF → GitHub Code Scanning (Security tab)
  4. Fail job if high-severity findings (--error)
```

- Uses `semgrep/semgrep-action` or raw `pip install semgrep` + CLI
- SARIF upload via `github/codeql-action/upload-sarif@v3` → visible in Security tab (free for public repos)
- Diff-aware scan on PRs: `--baseline-commit ${{ github.event.pull_request.base.sha }}`

### 3.2 GitLab CI (`.gitlab-ci.yml`)

```
Stage: sast (fits into standard GitLab pipeline stages)
Image: semgrep/semgrep:latest (official Docker image)
Script: semgrep scan --config .semgrep/semgrep.yml
                    --gitlab-sast --output gl-sast-report.json
Artifact: gl-sast-report.json → GitLab Security Dashboard
```

- GitLab Ultimate: automatic display in MR Security tab
- GitLab Free: JSON artifact still generated, parseable by scripts
- Diff scan: set `SEMGREP_BASELINE_REF: $CI_MERGE_REQUEST_DIFF_BASE_SHA`

### 3.3 Pre-commit Hook (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/semgrep/pre-commit
    rev: v1.110.0       # pin to stable release
    hooks:
      - id: semgrep
        args: ['--config', '.semgrep/semgrep.yml', '--error']
```

- Runs on `git commit` against staged files only (fast)
- `--error` flag makes commit fail on any finding
- Developer sees finding + fix hint before push
- Works offline (no login required for OSS rules)

---

## 4. Script Design: `scripts/sqli.sh`

This is the primary teaching script. Each script follows this pattern:

```
Usage: ./scripts/sqli.sh [--path <dir>] [--output <format>] [--fix]
       Runs a focused Semgrep scan for the vulnerability class.
       Works identically on GitHub Actions, GitLab CI, or local dev.
       Exit code: 0 = clean, 1 = findings (CI-compatible).
```

### Script Template Pattern

All scripts share the same structure so developers can read one and understand all:

```bash
#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# scripts/sqli.sh — SQL Injection scan
# Works on: macOS, Linux, GitHub Actions, GitLab CI
# Requires: semgrep (pip install semgrep)
# ──────────────────────────────────────────────────────────────────
set -euo pipefail

SCAN_PATH="${1:-.}"
OUTPUT_FORMAT="${SEMGREP_OUTPUT_FORMAT:-text}"   # text | json | sarif | gitlab-sast

semgrep scan \
  --config p/sql-injection \
  --config .semgrep/rules/ \
  --severity WARNING \
  --$OUTPUT_FORMAT \
  "$SCAN_PATH"
```

### Script → Vulnerability Class Mapping

| Script | Primary Packs | Custom Rules | Key Sinks |
|---|---|---|---|
| `sqli.sh` | `p/sql-injection` | sqli.yml | cursor.execute, db.query, JDBC Statement |
| `unsanitized-input.sh` | `p/bandit`, `p/command-injection` | — | os.system, subprocess shell=True, open(path) |
| `output-encoding.sh` | `p/xss`, `p/react` | output-encoding.yml | innerHTML, dangerouslySetInnerHTML, v-html |
| `ai-agent-exec.sh` | — | ai-agent.yml | eval(llm_*), exec(llm_*), subprocess(llm_cmd), PythonREPLTool |
| `secrets.sh` | `p/secrets` | — | env vars, config files, hardcoded strings |
| `weak-crypto.sh` | `p/bandit`, `p/insecure-transport` | — | MD5, SHA1, random.random, ssl CERT_NONE |
| `jwt.sh` | `p/jwt` | — | algorithm=none, verify=False |
| `sensitive-logging.sh` | — | logging.yml | logger.info(password), console.log(token) |
| `prototype-pollution.sh` | `p/eslint-plugin-security` | — | obj[userKey], merge(userObj) |

---

## 5. Custom Rule Design (`.semgrep/rules/ai-agent.yml`)

The AI agent rules are the most novel part of this tutorial — no registry pack covers these yet.

### Rule: eval-on-llm-output

```yaml
rules:
  - id: eval-on-llm-output
    message: >
      LLM response passed to eval()/exec() without validation.
      An attacker can manipulate the AI to produce malicious code.
    severity: ERROR
    languages: [python]
    mode: taint
    pattern-sources:
      - patterns:
          - pattern: $RESPONSE = $CLIENT.chat.completions.create(...)
          - pattern: $RESPONSE = $CLIENT.messages.create(...)
          - pattern: $RESPONSE.choices[0].message.content
          - pattern: $RESPONSE.content[0].text
    pattern-sinks:
      - patterns:
          - pattern: eval($X)
          - pattern: exec($X)
          - pattern: subprocess.run($X, ...)
          - pattern: os.system($X)
    metadata:
      owasp: "LLM05: Improper Output Handling"
      cwe: "CWE-94: Improper Control of Generation of Code"
```

### Rule: prompt-injection-system-prompt

```yaml
  - id: prompt-injection-concat
    message: >
      User input concatenated directly into system prompt string.
      Use explicit role separation (system vs user messages) instead.
    severity: WARNING
    languages: [python, javascript, typescript]
    pattern: |
      $PROMPT = ... + $USER_INPUT + ...
      ...
      messages=[{"role": "system", "content": $PROMPT}, ...]
    metadata:
      owasp: "LLM01: Prompt Injection"
```

### Rule: langchain-dangerous-flags

```yaml
  - id: langchain-allow-dangerous-code
    message: >
      LangChain dangerous execution flag enabled.
      This allows arbitrary code execution from LLM output.
    severity: ERROR
    languages: [python]
    patterns:
      - pattern: $TOOL = PythonREPLTool(...)
      - pattern: $CHAIN = load_chain(..., allow_dangerous_code=True, ...)
      - pattern: $AGENT = create_agent(..., allow_dangerous_deserialization=True, ...)
    metadata:
      owasp: "LLM06: Excessive Agency"
```

---

## 6. Enterprise Tier — What You'd Gain

> **This tutorial works 100% on the free OSS tier.** The items below are highlighted so developers understand the upgrade path and detection gap.

### 6.1 Cross-File Taint Analysis (Pro)

OSS limitation: taint tracking stops at function boundaries. Example:

```python
# file1.py
def get_username():
    return request.args.get("name")   # tainted source

# file2.py  — OSS MISSES this
from file1 import get_username
cursor.execute(f"SELECT * FROM users WHERE name='{get_username()}'")  # sink
```

Pro engine tracks this across files → 44% → 72%+ detection rate improvement.

### 6.2 Semgrep Supply Chain / SCA (Pro)

- Identifies which vulnerable dependency versions are actually **reachable** from your code
- Generates SBOM, maps CVEs to call paths
- OSS alternative: run `pip-audit` or `npm audit` (not integrated into Semgrep)

### 6.3 Semgrep Secrets with Validation (Pro)

- Tests discovered secrets against live APIs to confirm they are **active** (reduces false positives 90%+)
- OSS finds the pattern; Pro confirms the key works

### 6.4 Semgrep Assistant — AI Triage (Pro)

- AI-powered finding triage: marks findings as true/false positive automatically
- Auto-generates remediation PRs
- Relevant to this tutorial since we cover AI in security

### 6.5 Compliance Reports (Enterprise)

- Pre-built dashboards: SOC 2, ISO 27001, PCI-DSS, OWASP Top 10
- Ticketing integrations (Jira, Linear, GitHub Issues auto-creation)

---

## 7. Implementation Plan

### Task 1: Repository Scaffold

**Files:**
- Create: `README.md`
- Create: `.gitignore`
- Create: `.semgrep/semgrep.yml`

- [ ] Initialize git repo: `git init && git commit --allow-empty -m "chore: init"`
- [ ] Create `README.md` with tutorial overview and quick-start
- [ ] Create `.gitignore` (Python, Node, Java build artifacts)
- [ ] Create `.semgrep/semgrep.yml` master config pointing to all packs + `rules/` dir
- [ ] Commit: `git commit -m "chore: scaffold repo"`

### Task 2: Core Bash Scripts

**Files:**
- Create: `scripts/sqli.sh`
- Create: `scripts/unsanitized-input.sh`
- Create: `scripts/output-encoding.sh`
- Create: `scripts/ai-agent-exec.sh`
- Create: `scripts/secrets.sh`
- Create: `scripts/weak-crypto.sh`
- Create: `scripts/jwt.sh`
- Create: `scripts/sensitive-logging.sh`
- Create: `scripts/prototype-pollution.sh`
- Create: `scripts/run-all.sh`

- [ ] Write `scripts/sqli.sh` with `p/sql-injection`, argument parsing, exit codes
- [ ] Write `scripts/unsanitized-input.sh` with `p/bandit` + `p/command-injection`
- [ ] Write `scripts/output-encoding.sh` with `p/xss` + `p/react`
- [ ] Write `scripts/ai-agent-exec.sh` pointing to custom `.semgrep/rules/ai-agent.yml`
- [ ] Write remaining scripts (`secrets`, `weak-crypto`, `jwt`, `sensitive-logging`, `prototype-pollution`)
- [ ] Write `scripts/run-all.sh` that loops and calls each, collecting exit codes
- [ ] `chmod +x scripts/*.sh`
- [ ] Commit: `git commit -m "feat: add security scan scripts"`

### Task 3: Custom Semgrep Rules

**Files:**
- Create: `.semgrep/rules/ai-agent.yml`
- Create: `.semgrep/rules/logging.yml`
- Create: `.semgrep/rules/output-encoding.yml`

- [ ] Write `ai-agent.yml` — rules: `eval-on-llm-output`, `prompt-injection-concat`, `langchain-dangerous-flags`, `unvalidated-tool-args`
- [ ] Write `logging.yml` — rules: `password-in-log`, `token-in-log`, `pii-in-log`
- [ ] Write `output-encoding.yml` — rules: `missing-httponly`, `missing-secure-flag`, `missing-csp-header`
- [ ] Test each rule against example files: `semgrep --test .semgrep/rules/`
- [ ] Commit: `git commit -m "feat: add custom Semgrep rules"`

### Task 4: Vulnerable + Fixed Examples

**Files:**
- Create: `examples/python/vuln_sqli.py` + `fixed_sqli.py`
- Create: `examples/python/vuln_cmd_injection.py` + `fixed_cmd_injection.py`
- Create: `examples/python/vuln_ai_agent.py` + `fixed_ai_agent.py`
- Create: `examples/javascript/vuln_xss.js` + `fixed_xss.js`
- Create: `examples/javascript/vuln_prototype.js` + `fixed_prototype.js`
- Create: `examples/java/VulnSQLi.java` + `FixedSQLi.java`

- [ ] Write Python SQLi pair: raw `f"SELECT...{user_input}"` → parameterized `cursor.execute(sql, (user_input,))`
- [ ] Write Python cmd injection pair: `os.system(f"ls {path}")` → `subprocess.run(["ls", path])`
- [ ] Write Python AI agent pair: `eval(llm_response)` → validated tool dispatch dict
- [ ] Write JS XSS pair: `innerHTML = req.query.q` → `textContent` + DOMPurify
- [ ] Write JS prototype pollution pair: `obj[req.body.key] = val` → `Object.create(null)` with validation
- [ ] Write Java SQLi pair: `Statement.execute("SELECT..."+input)` → `PreparedStatement`
- [ ] Verify `./scripts/sqli.sh examples/` finds vulns, not fixed files
- [ ] Commit: `git commit -m "feat: add vulnerable and fixed example files"`

### Task 5: GitHub Actions Workflow

**Files:**
- Create: `.github/workflows/semgrep.yml`

- [ ] Write GitHub Actions workflow:
  - Trigger on `push` and `pull_request` to all branches
  - `pip install semgrep`
  - Run `semgrep scan --config .semgrep/semgrep.yml --sarif -o semgrep.sarif`
  - Upload SARIF via `github/codeql-action/upload-sarif@v3`
  - Diff-scan on PRs using `--baseline-commit ${{ github.event.pull_request.base.sha }}`
  - Job fails (`--error`) on any `ERROR` severity finding
- [ ] Commit: `git commit -m "ci: add GitHub Actions Semgrep workflow"`

### Task 6: GitLab CI Pipeline

**Files:**
- Create: `.gitlab-ci.yml`

- [ ] Write GitLab CI pipeline:
  - Image: `semgrep/semgrep:latest`
  - Stage: `sast`
  - Script: `semgrep scan --config .semgrep/semgrep.yml --gitlab-sast -o gl-sast-report.json`
  - Artifact: `gl-sast-report.json` with `reports: sast:` key (GitLab Security Dashboard compatible)
  - Env var `SEMGREP_BASELINE_REF: $CI_MERGE_REQUEST_DIFF_BASE_SHA` for diff scans
  - Note in comments: GitLab Ultimate required for Security Dashboard; Free tier can `cat` the JSON artifact
- [ ] Commit: `git commit -m "ci: add GitLab CI Semgrep pipeline"`

### Task 7: Pre-commit Hook

**Files:**
- Create: `.pre-commit-config.yaml`

- [ ] Write `.pre-commit-config.yaml`:
  - `repo: https://github.com/semgrep/pre-commit`
  - Hook `id: semgrep` with `--config .semgrep/semgrep.yml --error`
  - Additional hook: `id: semgrep-ci` (for teams with Semgrep Cloud login)
- [ ] Add `pre-commit install` instructions to README
- [ ] Commit: `git commit -m "chore: add pre-commit Semgrep hook"`

### Task 8: Tutorial Documentation

**Files:**
- Modify: `README.md` (full tutorial)
- Create: `docs/enterprise-upgrade.md`
- Create: `docs/writing-custom-rules.md`

- [ ] Expand `README.md`:
  - Module 1: Install Semgrep, run first scan
  - Module 2: Pre-commit hook setup
  - Module 3: GitHub Actions integration
  - Module 4: GitLab CI integration
  - Module 5: Understanding findings (severity, OWASP mapping)
  - Module 6: Writing custom rules (ai-agent.yml walkthrough)
  - Module 7: Fixing findings (link to examples/)
- [ ] Write `docs/enterprise-upgrade.md`: feature gap table, ROI calculation template
- [ ] Write `docs/writing-custom-rules.md`: taint mode walkthrough, test harness
- [ ] Commit: `git commit -m "docs: complete tutorial documentation"`

---

## 8. Developer Learning Path (Tutorial Flow)

```
1. Clone repo
2. pip install semgrep pre-commit
3. pre-commit install
4. Make a change → git commit → see pre-commit block SQLi in examples/
5. Push branch → GitHub/GitLab CI runs full scan → see SARIF/JSON report
6. Fix example → push → CI passes
7. Read .semgrep/rules/ai-agent.yml → understand taint rule structure
8. Write own rule for a custom sink in their app
9. Read docs/enterprise-upgrade.md → understand cross-file gap
```

---

## 9. Quick-Start Commands (Reference)

```bash
# Install
pip install semgrep

# Scan everything (free OSS packs)
./scripts/run-all.sh

# Scan specific class
./scripts/sqli.sh ./src
./scripts/ai-agent-exec.sh ./src

# One-liner against OWASP Top 10
semgrep scan --config p/owasp-top-ten .

# Test custom rules
semgrep --test .semgrep/rules/

# Generate SARIF for GitHub
semgrep scan --config .semgrep/semgrep.yml --sarif -o semgrep.sarif .

# Generate GitLab SAST JSON
semgrep scan --config .semgrep/semgrep.yml --gitlab-sast -o gl-sast-report.json .
```

---

## 10. Free vs Enterprise Decision Matrix

| Capability | OSS Free | Team $35/dev/mo | Enterprise Custom |
|---|---|---|---|
| Pattern matching | Yes | Yes | Yes |
| Single-function taint | Yes | Yes | Yes |
| Cross-file taint | No | **Yes** | **Yes** |
| 2,800+ community rules | Yes | Yes | Yes |
| 20,000+ Pro rules | No | **Yes** | **Yes** |
| Supply Chain (SCA + reachability) | No | **Yes** | **Yes** |
| Secrets with live validation | No | **Yes** | **Yes** |
| AI triage (Semgrep Assistant) | No | **Yes** | **Yes** |
| Compliance dashboards | No | No | **Yes** |
| SSO / SAML | No | No | **Yes** |
| Self-hosted deployment | No | No | **Yes** |
| GitHub Security tab (SARIF) | **Yes** | **Yes** | **Yes** |
| GitLab SAST artifact | **Yes** | **Yes** | **Yes** |
| Pre-commit hook | **Yes** | **Yes** | **Yes** |
| Custom rule writing | **Yes** | **Yes** | **Yes** |
| Detection rate (independent tests) | ~44% | ~72% | ~75%+ |

**Recommended upgrade trigger:** When your team has > 10 developers, or when you need cross-file taint to reduce false negatives on complex codebases (e.g. Django views calling service layer calling ORM with user input flowing across 3+ files).

---

*Sources consulted: Semgrep docs (semgrep.dev), semgrep/semgrep-rules GitHub, OWASP LLM Top 10 (2025), Semgrep pricing page, Semgrep Pro rules documentation.*
