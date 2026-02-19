# secretscan

<p align="center">
  <img src="https://img.shields.io/badge/patterns-100+-blue" alt="100+ patterns">
  <img src="https://img.shields.io/badge/categories-6-purple" alt="6 categories">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License">
  <img src="https://img.shields.io/badge/install-clawhub-blue" alt="ClawHub">
  <img src="https://img.shields.io/badge/zero-telemetry-brightgreen" alt="Zero telemetry">
</p>

<h3 align="center">Find the secrets your code is leaking. Fix them before attackers do.</h3>

<p align="center">
  <a href="https://secretscan.pages.dev">Website</a> &middot;
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="#detection-categories">Categories</a> &middot;
  <a href="https://secretscan.pages.dev/#pricing">Pricing</a>
</p>

---

## Your codebase has secrets. Hardcoded ones.

Studies show that 1 in 10 repositories on GitHub contains at least one hardcoded secret. AWS keys in config files. Stripe tokens in environment defaults. Private keys checked into source control. Connection strings with plaintext passwords. JWT signing secrets as string literals.

A single leaked secret can compromise your entire infrastructure. Attackers scan public repositories continuously. Internal leaks spread through CI logs, error messages, and shared configs.

**SecretScan finds the leaks before they become breaches.** Pre-commit hooks. Local scanning. 100+ patterns across 6 detection categories. Entropy analysis for unknown patterns. Zero data leaves your machine.

## Quick Start

```bash
# 1. Install via ClawHub (free)
clawhub install secretscan

# 2. Scan your repo
secretscan scan

# 3. Install pre-commit hooks (Pro)
secretscan hooks install
```

That's it. Every commit is now scanned for secrets before it lands.

## What It Does

### Scan files for hardcoded secrets
One command to scan any file, directory, or your entire repo. 100+ regex patterns detect secrets across API keys, tokens, passwords, private keys, cloud credentials, and high-entropy strings.

### Block commits with pre-commit hooks
Install a lefthook pre-commit hook that scans every staged file. If secrets are detected, the commit is blocked with a clear remediation message.

### Generate secret scan reports
Produce markdown reports with severity breakdowns, secret categories, and remediation priority. Ideal for security reviews and compliance audits.

### Deep audit with entropy analysis
Detect high-entropy strings even when they don't match known patterns. Shannon entropy analysis catches novel or obfuscated secrets in variable assignments.

### Baseline known secrets
Record existing secrets in legacy codebases so future scans only report new leaks. Allowlist files let teams manage known exceptions.

### SARIF output for CI/CD
Generate SARIF v2.1.0 output compatible with GitHub Code Scanning, Azure DevOps, and other CI systems.

## How It Compares

| Feature | SecretScan | git-secrets ($0) | TruffleHog ($0) | detect-secrets ($0) | gitleaks ($0) | Talisman ($0) |
|---------|:----------:|:-----------------:|:---------------:|:-------------------:|:-------------:|:-------------:|
| 100+ patterns | Yes | ~10 | ~40 | ~30 | ~60 | ~20 |
| Entropy analysis | Yes | No | Yes | Yes | Yes | No |
| Pre-commit hooks | Yes | Yes | No | Yes | Yes | Yes |
| Baseline/allowlist | Yes | No | No | Yes | Yes | No |
| SARIF output | Yes | No | No | No | Yes | No |
| Zero config scan | Yes | Config required | Yes | Config required | Yes | Config required |
| Offline license | Yes | N/A | N/A | N/A | N/A | N/A |
| Local-only (no cloud) | Yes | Yes | Yes | Yes | Yes | Yes |
| Zero telemetry | Yes | Yes | Yes | Yes | Yes | Yes |
| No binary deps | Yes | Python | Python | Python | Go binary | Go binary |
| Score & grades | Yes | No | No | No | No | No |
| ClawHub integration | Yes | No | No | No | No | No |
| Price (individual) | Free/$19/mo | Free | Free | Free | Free | Free |

## Detection Categories

SecretScan detects 100+ secret patterns across 6 categories:

### API Keys & Tokens (25 patterns)

| Check | Severity | Description |
|-------|----------|-------------|
| AWS Access Keys | Critical | AKIA-prefixed access key IDs |
| GitHub Tokens | Critical | ghp_, gho_, ghs_ prefixed tokens |
| Stripe Keys | Critical | sk_live_, sk_test_ prefixed keys |
| Google API Keys | High | AIza-prefixed API keys |
| Slack Tokens | Critical | xoxb-, xoxp- prefixed tokens |
| OpenAI Keys | Critical | sk- prefixed OpenAI API keys |
| Anthropic Keys | Critical | sk-ant- prefixed Anthropic keys |
| npm Tokens | High | npm_ prefixed tokens |
| HuggingFace Tokens | High | hf_ prefixed tokens |
| Twilio, SendGrid, etc. | High | Service-specific token patterns |

### Passwords & Credentials (20 patterns)

| Check | Severity | Description |
|-------|----------|-------------|
| Password assignments | Critical | password = "..." in source code |
| Basic auth headers | Critical | Hardcoded Authorization: Basic headers |
| Connection strings | Critical | Database URLs with inline credentials |
| .env patterns | High | Committed .env values with secrets |
| JDBC URLs | Critical | JDBC connection strings with passwords |
| MongoDB/Redis URIs | Critical | Database URIs with embedded auth |

### Private Keys & Certificates (15 patterns)

| Check | Severity | Description |
|-------|----------|-------------|
| RSA Private Keys | Critical | BEGIN RSA PRIVATE KEY headers |
| EC/DSA/OPENSSH Keys | Critical | Various private key format headers |
| PGP Private Keys | Critical | PGP PRIVATE KEY BLOCK headers |
| PKCS8 Keys | Critical | PKCS8 encoded private keys |
| SSH Private Keys | Critical | OpenSSH private key content |

### Cloud & Infrastructure (20 patterns)

| Check | Severity | Description |
|-------|----------|-------------|
| AWS Secret Keys | Critical | 40-char base64 secret access keys |
| Azure Storage Keys | Critical | Azure storage account keys |
| GCP Service Accounts | Critical | Google Cloud service account JSON |
| Heroku API Keys | High | Heroku API key patterns |
| Vault Tokens | Critical | HashiCorp Vault token patterns |
| Terraform Secrets | High | Secrets in Terraform state/config |

### JWT & Session Secrets (10 patterns)

| Check | Severity | Description |
|-------|----------|-------------|
| JWT_SECRET | High | JWT signing secrets in assignments |
| SESSION_SECRET | High | Session secrets in config |
| HMAC Keys | High | Hardcoded HMAC signing keys |
| Encryption Keys | High | Encryption keys as string literals |

### Generic High-Entropy (10+ patterns)

| Check | Severity | Description |
|-------|----------|-------------|
| Hex strings (32+ chars) | Medium | Long hex strings in assignments |
| Base64 in secret vars | Medium | Base64-encoded values in secret-named variables |
| Random config strings | Medium | High-entropy strings in config assignments |

## Pricing

| Feature | Free | Pro ($19/user/mo) | Team ($39/user/mo) |
|---------|:----:|:------------------:|:-------------------:|
| One-shot secret scan | 5 files | Unlimited | Unlimited |
| 100+ detection patterns | Yes | Yes | Yes |
| Entropy analysis | Basic | Full | Full |
| Pre-commit hooks | | Yes | Yes |
| Secret scan reports | | Yes | Yes |
| Deep audit mode | | Yes | Yes |
| Baseline/allowlist | | | Yes |
| Custom policy rules | | | Yes |
| SARIF output | | | Yes |
| CI/CD integration | | | Yes |

## Configuration

Add to `~/.openclaw/openclaw.json`:

```json
{
  "skills": {
    "entries": {
      "secretscan": {
        "enabled": true,
        "apiKey": "YOUR_LICENSE_KEY",
        "config": {
          "severityThreshold": "high",
          "ignorePatterns": ["**/test/**", "**/fixtures/**", "**/*.test.*"],
          "ignoreChecks": ["EN-001"],
          "allowlistFile": ".secretscan-allowlist",
          "entropyThreshold": 4.5,
          "reportFormat": "markdown"
        }
      }
    }
  }
}
```

## Ecosystem

SecretScan is part of the ClawHub code quality suite:

- **[EnvGuard](https://envguard.pages.dev)** -- Pre-commit secret detection
- **[DepGuard](https://depguard.pages.dev)** -- Dependency vulnerability scanning
- **[ConfigSafe](https://configsafe.pages.dev)** -- Infrastructure configuration auditing
- **[APIShield](https://apishield.pages.dev)** -- API security scanning
- **[DeadCode](https://deadcode.pages.dev)** -- Dead code and unused export detection
- **[TypeDrift](https://typedrift.pages.dev)** -- Type safety drift detection
- **[PerfGuard](https://perfguard.pages.dev)** -- Performance regression detection
- **[GitPulse](https://gitpulse.pages.dev)** -- Git workflow analytics
- **[DocSync](https://docsync.pages.dev)** -- Documentation drift detection
- **[MigrateSafe](https://migratesafe.pages.dev)** -- Database migration safety checking
- **[LicenseGuard](https://licenseguard.pages.dev)** -- License compliance scanning
- **[SecretScan](https://secretscan.pages.dev)** -- Hardcoded secrets & credential leak detection

## Privacy

- 100% local -- no code sent externally
- Zero telemetry
- Offline license validation
- Pattern matching only -- no AST parsing, no external dependencies beyond bash

## License

MIT
