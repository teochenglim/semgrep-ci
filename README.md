# Semgrep CI — AI DevSecOps Tutorial

A hands-on tutorial repository showing how to use **Semgrep OSS (free)** as an automated security gate in CI/CD pipelines and as a pre-commit hook.

Every file in `src/` is intentionally vulnerable. Each `scripts/` script catches it. You learn by watching the scanner fail, then fixing the code.

---

## What's covered

| Script | Catches | Source files |
|---|---|---|
| `scripts/sqli.sh` | SQL injection — f-string, `.format()`, `+` concat, template literals | `src/sqli.py`, `src/sqli.ts` |
| `scripts/unsanitized-input.sh` | Command injection, path traversal, SSRF, SSTI, XXE | `src/unsanitized_input.py` |
| `scripts/output-encoding.sh` | DOM XSS, `innerHTML`, `dangerouslySetInnerHTML`, missing cookie flags | `src/output_encoding.ts` |
| `scripts/ai-agent-exec.sh` | `eval(llm_output)`, `PythonREPLTool`, prompt injection (OWASP LLM01/05/06) | `src/ai_agent.py` |
| `scripts/secrets.sh` | Hardcoded API keys, passwords, tokens | `src/secrets.py` |
| `scripts/weak-crypto.sh` | MD5/SHA1, `random.random()`, `ssl.CERT_NONE` | `src/weak_crypto.py` |
| `scripts/jwt.sh` | `verify_signature=False`, hardcoded JWT secret | `src/jwt_vuln.py` |
| `scripts/sensitive-logging.sh` | `password` / `token` in log calls | `src/sensitive_logging.py` |
| `scripts/prototype-pollution.sh` | Unsafe bracket notation, unguarded `merge()` | `src/prototype_pollution.ts` |

---

## Quick start

### 1. Install Semgrep

```bash
pip install semgrep
semgrep --version   # needs >= 1.60.0
```

### 2. Clone and run

```bash
git clone <this-repo>
cd semgrep-ci

# Run a single scan class
./scripts/sqli.sh src/

# Run all scans at once
./scripts/run-all.sh src/
```

Expected result: **exit 1** — the scanner finds vulnerabilities in every `src/` file. That's correct. Your job is to fix them.

---

## Tutorial: SQL injection walkthrough

This is the core example. Everything else follows the same pattern.

### Step 1 — See the finding

```bash
./scripts/sqli.sh src/sqli.py
```

You'll see two passes:

- **Pass 1 (taint rules)** — `p/sql-injection` traces HTTP request input through function calls into SQL sinks. Catches the Flask route in `src/sqli.py`.
- **Pass 2 (pattern rules)** — `.semgrep/rules/sqli.yml` catches f-string/`.format()`/concat patterns anywhere, even in helper functions without HTTP context.

### Step 2 — Understand why it's vulnerable

Open [src/sqli.py](src/sqli.py). The vulnerable pattern:

```python
# BAD — attacker sends: name = ' OR '1'='1
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
```

The user-controlled value `name` is embedded directly into the SQL string. The database interprets it as SQL, not data.

### Step 3 — Fix it

```python
# GOOD — database driver escapes the value
cur.execute("SELECT * FROM users WHERE name = %s", (name,))
```

For TypeScript with `pg`:

```typescript
// BAD
pool.query(`SELECT * FROM users WHERE id = ${id}`)

// GOOD — positional parameter
pool.query('SELECT * FROM users WHERE id = $1', [id])
```

### Step 4 — Confirm the scanner passes

After fixing `src/sqli.py` and `src/sqli.ts`, re-run:

```bash
./scripts/sqli.sh src/
# exit 0 — no findings
```

---

## How the scripts work

All nine scripts share the same structure:

```
1. Detect CI environment (GitHub Actions / GitLab CI / local)
2. Set output format:
     GitHub Actions → SARIF file   → upload to Code Scanning tab
     GitLab CI      → JSON file    → upload to Security Dashboard
     Local dev      → text to stdout
3. Run Semgrep (two passes for SQLi; one pass for others)
4. Exit 1 if any findings — blocks the pipeline
```

The two-pass design in `sqli.sh` is a **Semgrep v1.x workaround**: combining `--config p/registry-pack` with `--config local-rules.yml` in one command suppresses local rule findings. Running them as separate passes fixes this.

---

## CI integration

### GitHub Actions

Create `.github/workflows/semgrep.yml`:

```yaml
name: Semgrep Security Gate

on: [push, pull_request]

jobs:
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Semgrep
        run: pip install semgrep

      - name: Run all security scans
        run: ./scripts/run-all.sh .

      - name: Upload SARIF (SQLi)
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep-sqli-taint.sarif
          category: sqli-taint
```

Findings appear in the **Security → Code scanning** tab of your repo (free for public repos).

### GitLab CI

Create `.gitlab-ci.yml`:

```yaml
semgrep-sast:
  image: python:3.12-slim
  stage: test
  before_script:
    - pip install semgrep
  script:
    - ./scripts/run-all.sh .
  artifacts:
    reports:
      sast: gl-sast-sqli-taint.json
    paths:
      - "gl-sast-*.json"
    when: always
```

Findings appear in the **Security → Vulnerability Report** (GitLab Ultimate) or as downloadable JSON artifacts (GitLab Free).

### Pre-commit hook

Install [pre-commit](https://pre-commit.com/), then add `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/semgrep/pre-commit
    rev: v1.110.0
    hooks:
      - id: semgrep
        args: ['--config', '.semgrep/rules/', '--error']
```

```bash
pre-commit install
git commit -m "test"   # scanner runs on staged files only — fast
```

---

## Custom rules

The `src/ai_agent.py` vulnerabilities are caught by **custom rules** in `.semgrep/rules/ai-agent.yml` — no registry pack covers OWASP LLM Top 10 yet.

Example rule from that file:

```yaml
- id: llm-output-eval-exec
  message: >
    LLM response passed to eval() — OWASP LLM05 (Improper Output Handling).
    Fix: dispatch to a strict allow-listed function table instead.
  severity: ERROR
  languages: [python]
  pattern-either:
    - pattern: eval($RESP.choices[0].message.content)
    - pattern: exec($RESP.choices[0].message.content)
```

To test a rule in isolation:

```bash
semgrep scan --config .semgrep/rules/ai-agent.yml src/ai_agent.py
```

To write and test your own rule:

```bash
# Create your rule
cat > .semgrep/rules/my-rule.yml << 'EOF'
rules:
  - id: my-custom-check
    message: "Found dangerous pattern"
    severity: ERROR
    languages: [python]
    pattern: dangerous_function($X)
EOF

# Test it
semgrep scan --config .semgrep/rules/my-rule.yml src/
```

---

## Known gotchas (learned the hard way)

| Gotcha | Symptom | Fix |
|---|---|---|
| `--severity WARNING` filters rules by exact match | "0 Code rules / Nothing to scan" when local rules are `severity: ERROR` | Don't use `--severity`; use `--error` to control exit code |
| Registry pack + local rules in one `--config` chain | Local rule findings silently drop to 0 | Run as two separate `semgrep scan` commands |
| `p/sql-injection` taint needs an HTTP request source | 0 findings on standalone helper functions | Add a web route that passes `request.args` / `req.query` to the SQL call |
| TypeScript template literal pattern uses `${$VAR}` | Pattern `$VAR` inside backticks matches nothing | Write `` `...${$VAR}...` `` — use JS interpolation syntax around the metavar |

---

## Free vs Enterprise

Everything in this repo runs on the **free OSS tier**. Here's what upgrading unlocks:

| Capability | OSS (free) | Pro / Enterprise |
|---|---|---|
| Pattern-based rules | Yes | Yes |
| Single-function taint tracking | Yes | Yes |
| **Cross-file taint tracking** | No | **Yes** |
| 2,800+ community rules | Yes | Yes |
| **20,000+ Pro rules** | No | **Yes** |
| **Supply Chain (SCA + reachability)** | No | **Yes** |
| **Secrets validation against live APIs** | No | **Yes** |
| Detection rate (independent tests) | ~44% | ~72%+ |

The biggest free-tier gap is **cross-file taint**: if user input enters in `routes/user.py`, passes through `services/user.py`, and hits `db/queries.py`, OSS won't detect it. Pro tracks that flow across all three files.

---

## Repo structure

```
semgrep-ci/
├── src/                        # Intentionally vulnerable target files
│   ├── sqli.py / sqli.ts       # SQL injection (Python + TypeScript)
│   ├── unsanitized_input.py    # Command injection, path traversal
│   ├── output_encoding.ts      # DOM XSS, innerHTML
│   ├── ai_agent.py             # LLM eval, prompt injection
│   ├── secrets.py              # Hardcoded credentials
│   ├── weak_crypto.py          # MD5, random.random()
│   ├── jwt_vuln.py             # JWT misconfiguration
│   ├── sensitive_logging.py    # Passwords in logs
│   └── prototype_pollution.ts  # JS prototype pollution
│
├── scripts/                    # One scan script per vulnerability class
│   ├── run-all.sh              # Master runner
│   ├── sqli.sh                 # SQL injection
│   ├── unsanitized-input.sh
│   ├── output-encoding.sh
│   ├── ai-agent-exec.sh
│   ├── secrets.sh
│   ├── weak-crypto.sh
│   ├── jwt.sh
│   ├── sensitive-logging.sh
│   └── prototype-pollution.sh
│
├── .semgrep/rules/             # Custom Semgrep rules (OWASP LLM Top 10, etc.)
│   ├── sqli.yml
│   ├── ai-agent.yml
│   ├── logging.yml
│   └── output-encoding.yml
│
└── DESIGN.md                   # Architecture decisions and full rule catalogue
```
