---
name: secretscan
description: Hardcoded secrets & credential leak detector -- scans codebases for API keys, tokens, passwords, private keys, connection strings, and credentials across all languages
homepage: https://secretscan.pages.dev
metadata:
  {
    "openclaw": {
      "emoji": "\ud83d\udd10",
      "primaryEnv": "SECRETSCAN_LICENSE_KEY",
      "requires": {
        "bins": ["git", "bash"]
      },
      "install": [
        {
          "id": "lefthook",
          "kind": "brew",
          "formula": "lefthook",
          "bins": ["lefthook"],
          "label": "Install lefthook (git hooks manager)"
        }
      ],
      "os": ["darwin", "linux", "win32"]
    }
  }
user-invocable: true
disable-model-invocation: false
---

# SecretScan -- Hardcoded Secrets & Credential Leak Detector

SecretScan scans codebases for hardcoded API keys, tokens, passwords, private keys, connection strings, and credentials across all languages. It uses regex-based pattern matching against 100+ secret patterns, entropy analysis for high-entropy string detection, lefthook for git hook integration, and produces markdown reports with actionable remediation recommendations. 100% local. Zero telemetry.

## Commands

### Free Tier (No license required)

#### `secretscan scan [file|directory]`
One-shot secret scan of files or directories.

**How to execute:**
```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" scan [target]
```

**What it does:**
1. Accepts a file path or directory (defaults to current directory)
2. Discovers all source files (skips .git, node_modules, binaries, images, .min.js)
3. Runs 100+ secret detection patterns against each file
4. Performs entropy analysis on suspicious string assignments
5. Respects .gitignore and allowlist files
6. Calculates a secret exposure score (0-100) per file and overall
7. Grades: A (90-100), B (80-89), C (70-79), D (60-69), F (<60)
8. Outputs findings with: file, line number, check ID, severity, description, recommendation
9. Exit code 0 if score >= 70, exit code 1 if too many secrets found
10. Free tier limited to 5 files per scan

**Example usage scenarios:**
- "Scan my code for secrets" -> runs `secretscan scan .`
- "Check this file for hardcoded keys" -> runs `secretscan scan src/config.ts`
- "Find leaked credentials in my project" -> runs `secretscan scan src/`
- "Are there any API keys in my repo?" -> runs `secretscan scan .`

### Pro Tier ($19/user/month -- requires SECRETSCAN_LICENSE_KEY)

#### `secretscan hooks install`
Install git pre-commit hooks that scan staged files for secrets before every commit.

**How to execute:**
```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" hooks install
```

**What it does:**
1. Validates Pro+ license
2. Copies lefthook config to project root
3. Installs lefthook pre-commit hook
4. On every commit: scans all staged files for secrets, blocks commit if critical/high findings, shows remediation advice

#### `secretscan hooks uninstall`
Remove SecretScan git hooks.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" hooks uninstall
```

#### `secretscan report [directory]`
Generate a markdown secret scan report with findings, severity breakdown, and remediation steps.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" report [directory]
```

**What it does:**
1. Validates Pro+ license
2. Runs full scan of the directory
3. Generates a formatted markdown report from template
4. Includes per-file breakdowns, secret exposure scores, remediation priority
5. Output suitable for security reviews and compliance audits

#### `secretscan audit [directory]`
Deep secret audit with entropy analysis for high-entropy string detection.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" audit [directory]
```

**What it does:**
1. Validates Pro+ license
2. Runs full pattern scan plus deep entropy analysis
3. Detects high-entropy strings in variable assignments even without known patterns
4. Reports Shannon entropy scores for suspicious strings
5. Identifies base64 and hex-encoded secrets in config files

### Team Tier ($39/user/month -- requires SECRETSCAN_LICENSE_KEY with team tier)

#### `secretscan policy [directory]`
Enforce organization secret policies and custom rules.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" policy [directory]
```

**What it does:**
1. Validates Team+ license
2. Reads custom policy rules from openclaw.json configuration
3. Applies organization-specific secret detection rules
4. Reports policy violations with team-defined severity levels
5. Supports custom regex patterns and file exclusions

#### `secretscan sarif [directory]`
Generate SARIF output for CI/CD integration.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" sarif [directory]
```

**What it does:**
1. Validates Team+ license
2. Runs full scan of the directory
3. Outputs findings in SARIF v2.1.0 format
4. Compatible with GitHub Code Scanning, Azure DevOps, and other CI systems
5. Includes rule definitions, locations, and severity mappings

#### `secretscan baseline [directory]`
Baseline known secrets for allowlisting so they are excluded from future scans.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" baseline [directory]
```

**What it does:**
1. Validates Team+ license
2. Scans directory and records all current findings as baseline
3. Saves baseline to .secretscan-baseline.json
4. Future scans only report NEW secrets not in the baseline
5. Useful for legacy codebases with known accepted secrets

#### `secretscan status`
Show license and configuration information.

```bash
bash "<SKILL_DIR>/scripts/secretscan.sh" status
```

## Detected Secret Patterns

SecretScan detects 100+ secret patterns across 6 categories:

| Category | Examples | Severity |
|----------|----------|----------|
| **API Keys & Tokens** | AWS access keys (AKIA...), GitHub tokens (ghp_/gho_/ghs_), Stripe keys (sk_live_/sk_test_), Google API keys, Slack tokens, OpenAI/Anthropic keys, npm/PyPI tokens | Critical/High |
| **Passwords & Credentials** | password = "...", hardcoded basic auth, .env patterns, connection strings with passwords, JDBC/MongoDB/Redis URLs with credentials | Critical/High |
| **Private Keys & Certificates** | RSA/EC/DSA/OPENSSH/PGP PRIVATE KEY headers, SSH private keys, PKCS8 keys, PFX/P12 patterns | Critical |
| **Cloud & Infrastructure** | AWS secret keys, Azure storage keys, GCP service accounts, Heroku/DigitalOcean/Cloudflare tokens, Vault tokens, Terraform secrets, Docker registry passwords | Critical/High |
| **JWT & Session Secrets** | JWT_SECRET, SESSION_SECRET, COOKIE_SECRET, HMAC keys, signing keys, encryption keys in code | High/Medium |
| **Generic High-Entropy** | Hex strings >32 chars in assignments, base64 in secret-named vars, long random strings in config | Medium |

## Configuration

Users can configure SecretScan in `~/.openclaw/openclaw.json`:

```json
{
  "skills": {
    "entries": {
      "secretscan": {
        "enabled": true,
        "apiKey": "YOUR_LICENSE_KEY_HERE",
        "config": {
          "severityThreshold": "high",
          "ignorePatterns": ["**/test/**", "**/fixtures/**", "**/*.test.*"],
          "ignoreChecks": [],
          "allowlistFile": ".secretscan-allowlist",
          "entropyThreshold": 4.5,
          "reportFormat": "markdown"
        }
      }
    }
  }
}
```

## Important Notes

- **Free tier** works immediately with no configuration
- **All scanning happens locally** -- no code is sent to external servers
- **License validation is offline** -- no phone-home or network calls
- Pattern matching only -- no AST parsing, no external dependencies beyond bash
- Supports scanning all file types in a single pass
- Git hooks use **lefthook** which must be installed (see install metadata above)
- Exit codes: 0 = clean (score >= 70), 1 = secrets detected (for CI/CD integration)
- Entropy analysis uses Shannon entropy calculated in pure bash

## Error Handling

- If lefthook is not installed and user tries `hooks install`, prompt to install it
- If license key is invalid or expired, show clear message with link to https://secretscan.pages.dev/renew
- If a file is binary, skip it automatically with no warning
- If no scannable files found in target, report clean scan with info message
- If .secretscan-allowlist is missing, skip allowlist filtering gracefully

## When to Use SecretScan

The user might say things like:
- "Scan my code for secrets"
- "Find hardcoded API keys in my project"
- "Check for leaked credentials"
- "Are there any passwords in my repo?"
- "Scan for hardcoded tokens"
- "Find private keys in code"
- "Check if I accidentally committed secrets"
- "Detect AWS keys in my codebase"
- "Run a secret scan before I push"
- "Set up pre-commit hooks for secret detection"
- "Generate a security report"
- "Find connection strings with passwords"
- "Check for .env values in source code"
- "Scan for high-entropy strings"
- "Audit my code for credential leaks"
- "Generate SARIF output for my CI pipeline"
- "Baseline existing secrets in my legacy codebase"
