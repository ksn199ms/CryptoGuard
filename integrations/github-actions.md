# GitHub Actions CI/CD Integration Guide

## Running CryptoGuard in Project CI

### Option A: Reusable GitHub Action (`action.yml`)
```yaml
name: CryptoGuard Security Gate

on: [pull_request, push]

jobs:
  cryptoguard-ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ksn199ms/CryptoGuard@v0.8.0
        with:
          target: src/
          fail-on: high
          output-dir: reports/
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/findings.sarif
      - name: Upload CryptoGuard Reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cryptoguard-reports
          path: reports/
```

### Option B: Direct Python Invocation (Zero Mandatory Third-Party Dependencies)
```yaml
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run CryptoGuard CI Gate
        run: |
          python path/to/cryptoguard/scripts/cryptoguard.py ci src/ \
            --fail-on high \
            --output-dir reports/
```

### CI Policy Flags
- `--fail-on critical` — Fail build only on critical findings.
- `--fail-on high` — Fail build on critical and high findings (default).
- `--fail-on confirmed` — Fail on any confirmed/verified vulnerability.
- `--allow-needs-review` — Allow ambiguous `needs_investigation` items (strict fail-closed is the default in `0.8.0+`).
- `--exclude <glob>` / `--respect-gitignore` — Explicit scan exclusions (disclosed in coverage reports).
- `--baseline <file>` / `--save-baseline <file>` — Track approved baseline findings deterministically.
- `--allow-partial` — Permit partial coverage / unrecognized extension skips in non-strict runs.
- **Outputs:** `security-report.md`, `security-report.html`, `findings.sarif` (SARIF 2.1.0), `findings.json`/`csv`, `cbom.json`/`csv` (CycloneDX 1.7-aligned), `risk-register.json`/`csv`, `inventory.json`/`csv`.
- **Exit codes:** `0` = passed, `1` = findings exceeded threshold, `2` = scan failed, blocked by permissions, incomplete/partial coverage, expired/invalid inline suppressions, or inaccessible files.

## Separation of Mandatory vs. Optional Checks in This Repository

1. **Mandatory ([test.yml](../.github/workflows/test.yml)):** Runs `validate_skill.py`, unit/integration/E2E/accuracy tests, CI self-check on safe samples, and secret-leakage verification.
2. **Optional ([optional-security-scan.yml](../.github/workflows/optional-security-scan.yml)):** Manually dispatched Semgrep CE check against `rules/`.

## Policy Guardrails
- CI workflows fail PR checks and publish artifacts rather than auto-merging security edits or scanning unauthorized external URLs.
