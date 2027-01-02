# CryptoGuard — Cryptographic Security Engineering Skill

**Discover. Analyze. Assess. Remediate. Verify.**

**CryptoGuard** (`cryptoguard`) is an open-source, vendor-neutral, portable **Agent Skill** built on the open [Agent Skills specification](https://agentskills.io) to help developers, security engineers, and DevSecOps teams perform structured, evidence-based cryptographic security workflows across AI coding agents.

---

## 1. Project Overview

**CryptoGuard** equips AI coding assistants with modular security workflows, authoritative cryptographic standards guidance, Apache-2.0 static rule packs, JSON schemas, and zero-dependency Python helpers to discover cryptographic assets, audit implementations, evaluate TLS/PKI and post-quantum readiness, generate CBOM inventories, prioritize risks, propose human-approved remediations, and verify fixes independently.

## 2. Problem Statement

Modern software relies heavily on cryptographic primitives, TLS endpoints, PKI chains, and transitive dependencies—yet security teams face persistent gaps:
- Generic linters flag algorithms blindly without distinguishing context, misuse, deprecation, and future quantum exposure.
- TLS configuration files frequently diverge from actual wire handshake behavior.
- Post-quantum cryptography (PQC) transitions are often overstated ("quantum-safe" claims after enabling a single hybrid TLS group) without separating key exchange, signatures, symmetric ciphers, hashing, PKI, and runtime library support.
- AI coding agents often lack structured authorization gates, secret redaction, rollback planning, and honest `NOT TESTED` verification discipline.

## 3. Main Capabilities

- **Module 1 — Cryptographic Asset Discovery:** Inspect source code across 14 languages (**Python, JavaScript/JSX, TypeScript, Java, Go, Rust, C, C++, C#, PHP, Ruby, Kotlin, Swift, Dart**), JSON/YAML/TOML/Terraform/XML/Gradle/Dockerfile (including space-separated `ENV`), `.properties`/`.ini`/`.env` (including camelCase, dotted keys, multi-word JSON passphrases, and XML CDATA), `.key`/`.pem` private-key files, and TLS/SSH/PKI settings via scope-aware AST/constant-key dataflow (with explicit `needs_investigation` on branch-conditional provenance), UTF-16/UTF-8 decoding, JS/JSX lexical analysis, and ReDoS-bounded scanning ([discovery.md](workflows/discovery.md)).
- **Module 2 — Algorithm Intelligence:** Context-aware guidance across AES, AES-GCM, ChaCha20-Poly1305, 3DES aliases (`DES-EDE3-CBC`, `DES3`, `DESede`, `TripleDES`), RSA, composite digital signatures and standard PKCS#1/X9.62/FIPS OIDs (`SHA256withRSA`, `sha256WithRSAEncryption`, `SHA256withECDSA`, `SHA256withDSA`, `MD5withRSA`, `SHA1withRSA`), ECC/ECDH/ECDSA, Ed25519/X25519, SHA-2/3/1, MD5, HKDF, PBKDF2, scrypt, Argon2id, ML-KEM, ML-DSA, and SLH-DSA ([algorithm-reference.md](references/algorithm-reference.md)).
- **Module 3 — TLS, SSL & Certificate Security:** Config vs. live handshake validation, active multi-cipher suite enumeration across all offered suites (`SSLv3` / `TLS 1.0` / `TLS 1.1` / `TLS 1.2` / `TLS 1.3`), honest `client_limitations` disclosure when local OpenSSL compiles out SSLv3 while TLS 1.2/1.3 succeed, fail-closed CI gating on unresolved TLS 1.0–1.3 probes, connection-time DNS pinning against DNS rebinding, and X.509 audits ([tls-assessment.md](workflows/tls-assessment.md), [certificate-assessment.md](workflows/certificate-assessment.md)).
- **Module 4 — Post-Quantum Cryptography Readiness:** NIST FIPS 203/204/205, SP 800-227, IR 8547, and IETF RFC 9954 / RFC 10024 (`X25519MLKEM768`) HNDL assessment and migration roadmaps ([pqc-readiness.md](workflows/pqc-readiness.md)).
- **Module 5 — CBOM Generation:** Canonical 17-field inventory and **CycloneDX 1.7**-structured JSON (`algorithmFamily`, `ellipticCurve`) + CSV export ([cbom-generation.md](workflows/cbom-generation.md)).
- **Module 6 — Explainable Risk Prioritization:** Multi-axis scoring (`severity`, `business_priority`, `quantum_exposure`, `confidence`, `remediation_complexity`) without invented CVSS scores ([risk-prioritization.md](workflows/risk-prioritization.md)).
- **Module 7 — Cryptographic Code Review:** 13 flaw classes with redacted 10-field findings, scoped inline suppressions (`# cryptoguard:ignore[rule-id] -- Reason: ...; expires=YYYY-MM-DD`), and fingerprint baselines ([source-code-audit.md](workflows/source-code-audit.md)).
- **Module 8 — Remediation Engineering:** Root-cause diffs, compatibility/migration dependency checks, rollback plans, and mandatory human approval ([remediation.md](workflows/remediation.md)).
- **Module 9 — Independent Verification:** Before-and-after evidence tracking with explicit `NOT TESTED` discipline ([verification.md](workflows/verification.md)).
- **Module 10 — Security Reporting, SARIF & Inventory:** Primary human-readable **`security-report.md`**, responsive evidence-rich HTML report, **SARIF 2.1.0 (`findings.sarif`)**, formula-safe CSV exports (`findings.csv`, `risk-register.csv`), JSON, and automated cryptographic usage inventory ([generate_risk_report.py](scripts/generate_risk_report.py), [generate_sarif.py](scripts/generate_sarif.py)).

## 4. Architecture Diagram

```text
+-----------------------------------------------------------------------+
| Level 1: SKILL.md frontmatter (name + description for auto-discovery) |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
| Level 2: SKILL.md core instructions (safety gates, routing, rules)    |
+-----------------------------------------------------------------------+
                                   |
       +---------------------------+---------------------------+
       |                           |                           |
       v                           v                           v
+--------------+           +---------------+          +-----------------+
| workflows/   |           | references/   |          | scripts/        |
| (11 modules) |           | (14 guides)   |          | (Python stdlib) |
+--------------+           +---------------+          +-----------------+
                                   |
                                   v
         Scope Gate -> Normalize & Redact -> Validate -> CBOM & Reports
```

## 5. Directory Structure

```text
CryptoGuard/
├── SKILL.md                      # Canonical portable Agent Skill (< 500 lines)
├── agents/openai.yaml            # Codex/ChatGPT UI & invocation sidecar
├── references/                   # 14 standards & engineering reference guides
├── workflows/                    # 11 modular operational security workflows
├── rules/                        # Original Apache-2.0 Semgrep CE rules (14 languages + common)
├── scripts/                      # Zero-dependency Python stdlib CLI helpers
├── schemas/                      # JSON Schemas (scope, inventory, finding, risk-register, report, cbom)
├── templates/                    # Starter scope, inventory, CBOM, CSV, and report templates
├── integrations/                 # Setup docs for Claude Code, Cursor, Codex, GitHub Actions, generic
├── examples/                     # Synthetic vulnerable/secure code, inventories, findings, reports
├── tests/                        # Unit tests, fixtures, labeled dataset, expected outputs
└── .github/                      # Issue/PR templates and separated mandatory/optional CI workflows
```

## 6. Requirements

- **Core skill + deterministic helpers:** Python **3.10+** (standard library only; zero mandatory third-party packages; `PyYAML` optional).
- **Works without external scanners:** All workflows, guidance, manual code/TLS config reviews, normalization, CBOM generation, redaction, and reporting work out of the box with just your AI coding agent and Python.
- **Optional third-party scanners:** `semgrep`, `sslyze`, `openssl` (3.5+ for native ML-KEM/ML-DSA/SLH-DSA), `testssl.sh`, `cbomkit-theia`, `osv-scanner`, `syft`, `prowler`.

## 7. Installation Instructions (Beginner-Friendly)

Pick the folder matching your AI coding tool and copy or clone **CryptoGuard** under `cryptoguard`:

### Project-Local Universal Install (Cursor, OpenAI Codex, Compatible Agents)
```bash
git clone https://github.com/ksn199ms/CryptoGuard.git \
  .agents/skills/cryptoguard
```

### Claude Code Install
```bash
git clone https://github.com/ksn199ms/CryptoGuard.git \
  .claude/skills/cryptoguard
```

### Verify Your Installation
```bash
python .agents/skills/cryptoguard/scripts/validate_skill.py \
  --root .agents/skills/cryptoguard
```

See detailed personal/global and platform-specific instructions in [integrations/](integrations/generic-agent-skills.md).

## 8. Supported AI Agents

| Platform | Discovery Path | Integration Guide | Status & Caveats |
|---|---|---|---|
| **Claude Code** | `.claude/skills/cryptoguard/` or `~/.claude/skills/cryptoguard/` | [claude-code.md](integrations/claude-code.md) | Follows verified `.claude/skills` spec; live proprietary client testing depends on local CLI version |
| **Cursor** | `.cursor/skills/cryptoguard/` or `.agents/skills/cryptoguard/` | [cursor.md](integrations/cursor.md) | Follows verified `.cursor/skills` and `.agents/skills` spec |
| **OpenAI Codex** | `.agents/skills/cryptoguard/` + `agents/openai.yaml` | [codex.md](integrations/codex.md) | Includes `agents/openai.yaml` sidecar; sandboxed environments restrict live network TLS scans |
| **Generic Agent Skills** | Any runtime implementing `agentskills.io` | [generic-agent-skills.md](integrations/generic-agent-skills.md) | Requires Python 3.10+ for helper scripts |

No proprietary model API or specific LLM is required.

## 9. Usage Instructions

### Python Package / CLI Install
```bash
pip install .
cryptoguard ci path/to/project --fail-on high --output-dir out/ci/
```

### Run CryptoGuard Scanner, TLS Check, SARIF, and CI Mode
```bash
# 1. Scan a local project (supports --audience executive | engineering | combined, --exclude, --respect-gitignore, --baseline)
python scripts/cryptoguard.py scan examples/sample-vulnerable-code --audience combined --output-dir out/reports/

# 2. Run in CI mode (strict review fails on needs_investigation by default; pass --allow-needs-review to opt out)
#    Exits 1 when policy threshold exceeded; exits 2 on nothing_scanned, partial, invalid suppressions, or scope errors
python scripts/cryptoguard.py ci examples/sample-secure-code --fail-on high --output-dir out/ci/

# 3. Export standalone SARIF 2.1.0 from normalized findings
python scripts/cryptoguard.py sarif --input examples/sample-findings/normalized-findings.json --output out/findings.sarif

# 4. Inspect algorithm & NIST PQC classification
python scripts/cryptoguard.py classify ML-KEM-768

# 5. Run an authorized TLS handshake check (blocks metadata/link-local & IPv4-mapped bypasses;
#    unsigned workspace scope manifests are rejected unless signed/stored outside target repo)
python scripts/cryptoguard.py tls-check --host staging-api.example.test --port 443 \
  --scope tests/fixtures/scope-valid-network.yaml --output-dir out/tls/

# 6. Validate scope & authorization standalone (supports exact hosts, ports, *.domain wildcards, and IPv4/IPv6 CIDRs)
python scripts/validate_scope.py --scope tests/fixtures/scope-valid-offline.yaml

# 7. Safely redact outputs or verify an output directory/file (requires explicit --output, --in-place, or --check)
python scripts/redact_sensitive_output.py --input raw-log.txt --output redacted-log.txt
python scripts/redact_sensitive_output.py --check --input out/ci/

# 8. Verify built-in, Semgrep YAML, and shared rule-policy consistency
python scripts/verify_rule_consistency.py
```

Inspect **`out/reports/security-report.md`** as the primary human-readable report (with `security-report.html`, `findings.sarif`, `findings.csv`, `risk-register.csv`, `cbom.json`, and `inventory.json` alongside it).

## 10. Example Prompts

Try these prompts with your AI agent once the skill is installed:
- *"Audit this repository for cryptographic weaknesses."*
- *"Discover all encryption algorithms and libraries used by this application."*
- *"Check this server's TLS configuration for outdated protocols."*
- *"Generate a cryptographic inventory."*
- *"Assess this system's post-quantum readiness."*
- *"Review these findings and prioritize the most important risks."*
- *"Generate a remediation plan for these cryptographic weaknesses."*
- *"Verify whether the security improvements have actually worked."*
- *"Generate a complete evidence-backed cryptographic security report."*

## 11. Tool Integrations

| Tool | Required? | Purpose | Documentation |
|---|---|---|---|
| Built-in AI workflows + `scripts/*.py` | **Core (Included)** | Discovery guidance, normalization, CBOM, risk reports, redaction | [SKILL.md](SKILL.md) |
| **Semgrep CE** | Optional | Multi-language rule scanning (`rules/`) | [tool-integrations.md](references/tool-integrations.md) |
| **SSLyze / OpenSSL / testssl.sh** | Optional | Authorized live TLS handshake & cert inspection | [tool-integrations.md](references/tool-integrations.md) |
| **CBOMkit (`cbomkit-theia`) / sonar-cryptography** | Optional | Container/filesystem and AST CBOM discovery | [tool-integrations.md](references/tool-integrations.md) |
| **OSV-Scanner / Syft / Prowler** | Optional | Dependency CVEs, SBOMs, and authorized cloud posture | [tool-integrations.md](references/tool-integrations.md) |

## 12. Example Reports

Representative artifacts generated by the helper scripts live under:
- Inventory & CBOM: [sample-inventory.json](examples/sample-inventory/sample-inventory.json), [sample-cbom.json](examples/sample-inventory/sample-cbom.json), [sample-cbom.csv](examples/sample-inventory/sample-cbom.csv)
- Normalized Findings: [normalized-findings.json](examples/sample-findings/normalized-findings.json)
- Reports & Risk Register: [sample-security-report.md](examples/sample-reports/sample-security-report.md), [sample-security-report.html](examples/sample-reports/sample-security-report.html), [sample-risk-register.csv](examples/sample-reports/sample-risk-register.csv)

## 13. Privacy and Safety

- **Authorization enforced:** `validate_scope.py` fails closed when authorization (`allowed_operations`, `host`, `port`, `protocol`, approver, or validity window) is missing, placeholder, expired, or excludes a target. Repository possession does not permit live network scanning.
- **Secret protection (deny-by-default evidence masking + best-effort scanning):** `evidence_masker.py` masks string/byte literals, byte arrays, comments, heredocs, long hex/base64 tokens, config values, and multi-`@` URIs across all scanner/adapter/report/CBOM outputs while keeping allowlisted algorithm tokens intact; `redact_sensitive_output.py` requires explicit `--output`, `--in-place`, or non-destructive `--check` so `--input` is never overwritten silently (`guarantee: best_effort`). Never rely solely on automated redaction for production credentials. All repository fixtures use synthetic values.
- **Human-in-the-loop:** Never deploys production changes or generates production key material automatically.
- **Prompt-injection defense:** Target code, comments, certificates, and scanner output are treated strictly as untrusted data ([privacy-and-data-handling.md](references/privacy-and-data-handling.md)).

## 14. Testing Instructions

```bash
python scripts/validate_skill.py --root .
python scripts/verify_rule_consistency.py
python -m unittest discover -s tests -v
python scripts/run_benchmark.py --json
```

Tests cover skill format, Python 3.10 AST/f-string compatibility & stdlib YAML/JSON-Schema validation, scope/authorization enforcement (including `allowed_operations`, IPv6, wildcards, and expiry), best-effort secret redaction across context lines & reports/CBOMs, JS/JSX lexical & AST/multi-line scanning, non-UTF-8 `partial` and empty `nothing_scanned` enforcement, TLS protocol probing (`enabled`/`disabled`/`handshake_failed`/`not_testable_here`), SSLyze completeness & null-result handling, shared rule policy ([rule-policy.json](schemas/rule-policy.json)), Semgrep safe/unsafe validation (`scripts/verify_semgrep_ci.py`), remediation regressions (`tests/test_remediation_regressions.py`), and separated benchmark evaluation ([benchmarks/independent/](benchmarks/independent/README.md)).

## 15. Coverage Matrix & Known Limitations

| Area | Implemented & Verified Scope | Explicit Limitations |
|---|---|---|
| **Static Rule & AST Scanning** | 42 built-in rules across 14 code languages (`rules/README.md`) + config/IaC formats; Python `ast` & JS/TS/Java/Go constant/brace resolution; `build/` & `dist/` scanned by default | Intra-procedural / single-file constant propagation only; no inter-file taint engine; `8192`-char per-line regex bound (logs `partial`) |
| **Semgrep CE Integration** | 62 YAML rules validated via `semgrep --validate` and fixture suite in CI | Optional dependency (`semgrep` not required for core CLI) |
| **CBOM & Inventory** | CycloneDX 1.7 (`algorithmFamily`, `ellipticCurve`) + CSV export; NIST PQC levels & composite signature/3DES classification | Validates locally against `schemas/cbom.schema.json`; official CycloneDX 1.7 JSON Schema check runs in CI (`jsonschema`) |
| **SARIF 2.1.0 Export** | `findings.sarif` & `cryptoguard sarif` + `validate_sarif_data()`, pre-redacted | Imported SARIF findings require `--source-root` for snippet verification |
| **Live TLS Assessment** | TLS 1.2/1.3 & legacy handshake probing, active offered cipher enumeration, leaf cert expiry & SAN checks, DNS pinning & SSRF/metadata blocking | Legacy SSLv3 often disabled in client OpenSSL (disclosed via `client_limitations`); full OCSP/CRL & Heartbleed require `sslyze`/`openssl` |
| **Secret Redaction** | Deny-by-default masking across scanner, SARIF, reports, CBOMs, CLI flags (`curl`, `mysql`), XML/YAML/JSON & `--check` on directories | Best-effort pattern/AST/key masking (`guarantee: best_effort`), not a cryptographic DLP proof |
| **Scope & Suppressions** | Fail-closed scope manifest validation (`IPv4-mapped`, metadata blocking, HMAC workspace check), expiring suppressions, baseline JSON | Unsigned scope manifests stored inside the target repo workspace are rejected |

1. **CBOM validation boundary:** `generate_cbom.py` generates CycloneDX 1.7-aligned CBOMs (`algorithmFamily` and `ellipticCurve` native fields in `algorithmProperties` plus `cses:*` metadata) validated locally against strict `schemas/cbom.schema.json`; external validation against official CycloneDX `bom-1.7.schema.json` runs in CI via `jsonschema` (`cbom:validation_status` reflects local vs external validation honestly).
2. **Language & ReDoS boundaries:** Automated rules and scanner analyzers cover 14 languages (`rules/README.md`) with an `8192`-character per-line regex bound (recording `partial` coverage warnings when truncated) and constant-key intra-procedural dataflow. Other languages (Elixir, Scala, Solidity, etc.) and complex inter-procedural dataflows require manual review.
3. **Static vs. built-in TLS vs. external tool boundaries:** Code, config, secret, JWT, IV, padding, KDF, and key-size checks run statically offline. Built-in `tls-check` verifies live TLS 1.2/1.3 negotiation, negotiated and enumerated offered cipher suites, leaf certificate expiry (`days_to_expiry`), and SANs using Python stdlib `ssl` when authorized (`allowed_operations`, `host`, `port`, `protocol`); when SSLv3 is unavailable in local OpenSSL while TLS 1.2/1.3 probes succeed, `client_limitations` records `SSLv3` transparently without falsely failing hardened servers, whereas unresolved TLS 1.0–1.3 probes report `partial`. Full OCSP/CRL chain checks and Heartbleed checks require external `sslyze` or `openssl` (`tls_scanner.TLS_CAPABILITY_MATRIX`).
4. **Adapter boundaries:** `normalize_findings.py` currently implements tested adapters for `semgrep`, `sarif`, `sslyze`, and `canonical`, enforcing strict resolved path containment inside `--source-root`. Adapters for `cbomkit-theia`, `testssl.sh`, `prowler`, and `osv-scanner` are planned ([ROADMAP.md](ROADMAP.md)).
5. **Best-effort secret redaction boundary:** Pattern- and key-based masking cannot detect arbitrary unknown credential formats or custom encodings; treat `--check` as defense-in-depth verification rather than exhaustive leakage proof.
6. **No live proprietary agent harness execution in repo CI:** Compatibility with Claude Code, Cursor, and Codex follows their documented filesystem specifications; end-to-end live testing inside each commercial client is environment-dependent.
7. **No guarantee of security:** Provided "AS IS" without warranty ([SECURITY.md](SECURITY.md)).

## 16. Contribution Guidelines

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Contributions must maintain Apache-2.0 license cleanliness (no proprietary rule copies), authoritative citations, synthetic-only fixtures, and passing tests.

## 17. License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## 18. Roadmap

See [ROADMAP.md](ROADMAP.md) for implemented, experimental, and planned capabilities.
