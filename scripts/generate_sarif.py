#!/usr/bin/env python3
"""Generate and validate SARIF 2.1.0 outputs from CryptoGuard normalized findings."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from _common import CRYPTOGUARD_VERSION, REPO_ROOT, load_json, save_json
from redact_sensitive_output import redact_object, redact_text


_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "needs_investigation": "warning",
    "low": "note",
    "informational": "note",
}

_SARIF_SEVERITY_SCORE = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.0",
    "needs_investigation": "4.0",
    "low": "2.0",
    "informational": "1.0",
}


def build_sarif_from_findings(
    findings_doc: dict[str, Any],
    *,
    scan_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert canonical CryptoGuard findings JSON into a redacted SARIF 2.1.0 document."""
    redacted_doc, _ = redact_object(findings_doc)
    meta = scan_metadata or {}
    scan_status = str(meta.get("scan_status") or redacted_doc.get("scan_status") or "completed_clean")
    exec_ok = scan_status not in ("failed", "blocked", "inaccessible_files", "nothing_scanned")

    rules_index: dict[str, int] = {}
    rules_list: list[dict[str, Any]] = []
    results_list: list[dict[str, Any]] = []

    for f in redacted_doc.get("findings") or []:
        if not isinstance(f, dict):
            continue
        rid = str(f.get("rule_id") or f.get("finding_id") or "cryptoguard.finding")
        if rid not in rules_index:
            rules_index[rid] = len(rules_list)
            title_clean, _ = redact_text(str(f.get("title") or rid))
            why_clean, _ = redact_text(str(f.get("why_it_matters") or title_clean))
            fix_clean, _ = redact_text(str(f.get("recommended_fix") or "Remediate per CryptoGuard guidance."))
            cwes = [str(c) for c in (f.get("cwe_ids") or []) if c]
            rules_list.append(
                {
                    "id": rid,
                    "name": rid.replace(".", "_"),
                    "shortDescription": {"text": title_clean},
                    "fullDescription": {"text": why_clean},
                    "help": {"text": fix_clean},
                    "properties": {
                        "tags": ["security", "cryptography", *cwes],
                        "security-severity": _SARIF_SEVERITY_SCORE.get(str(f.get("severity", "medium")), "5.0"),
                    },
                }
            )

        sev = str(f.get("severity") or "needs_investigation")
        msg_raw = str(f.get("why_it_matters") or f.get("title") or rid)
        msg_clean, _ = redact_text(msg_raw)
        snippet_clean, _ = redact_text(str(f.get("evidence") or ""))
        uri_str = str(f.get("file") or "unknown").replace("\\", "/")
        line_no = max(1, int(f.get("line") or 0)) if isinstance(f.get("line"), int) else 1

        region_obj: dict[str, Any] = {"startLine": line_no}
        if snippet_clean:
            region_obj["snippet"] = {"text": snippet_clean}

        results_list.append(
            {
                "ruleId": rid,
                "ruleIndex": rules_index[rid],
                "level": _SARIF_LEVEL.get(sev, "warning"),
                "message": {"text": msg_clean},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri_str},
                            "region": region_obj,
                        }
                    }
                ],
                "properties": {
                    "finding_id": str(f.get("finding_id") or ""),
                    "severity": sev,
                    "confidence": str(f.get("confidence") or "medium"),
                    "classification": str(f.get("classification") or "suspected_pattern"),
                    "verification_status": str(f.get("verification_status") or "needs_investigation"),
                    "quantum_exposure": str(f.get("quantum_exposure") or "unknown"),
                    "recommended_fix": redact_text(str(f.get("recommended_fix") or ""))[0],
                    "redacted": True,
                },
            }
        )

    notifications: list[dict[str, Any]] = []
    for err in list(meta.get("errors") or []) + list(redacted_doc.get("scanner_errors") or []):
        err_clean, _ = redact_text(str(err))
        notifications.append({"level": "warning" if exec_ok else "error", "message": {"text": err_clean}})

    invocation: dict[str, Any] = {
        "executionSuccessful": exec_ok,
        "properties": {"scan_status": scan_status},
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CryptoGuard",
                        "semanticVersion": CRYPTOGUARD_VERSION,
                        "informationUri": "https://github.com/ksn199ms/CryptoGuard",
                        "rules": rules_list,
                    }
                },
                "invocations": [invocation],
                "results": results_list,
            }
        ],
    }
    final_sarif, _ = redact_object(sarif)
    return final_sarif


def validate_sarif_data(sarif: Any) -> list[str]:
    """Validate structural SARIF 2.1.0 conformance without external dependencies."""
    errors: list[str] = []
    if not isinstance(sarif, dict):
        return ["SARIF root must be a JSON object."]
    if sarif.get("version") != "2.1.0":
        errors.append(f"Invalid SARIF version {sarif.get('version')!r}; expected '2.1.0'.")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("SARIF `runs` must be a non-empty list.")
        return errors
    for idx, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append(f"SARIF runs[{idx}] must be an object.")
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict) or not driver.get("name"):
            errors.append(f"SARIF runs[{idx}].tool.driver.name is required.")
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"SARIF runs[{idx}].results must be a list.")
            continue
        for r_idx, res in enumerate(results):
            if not isinstance(res, dict):
                errors.append(f"SARIF runs[{idx}].results[{r_idx}] must be an object.")
                continue
            if not res.get("ruleId"):
                errors.append(f"SARIF runs[{idx}].results[{r_idx}] missing ruleId.")
            msg = res.get("message")
            if not isinstance(msg, dict) or not isinstance(msg.get("text"), str) or not msg["text"]:
                errors.append(f"SARIF runs[{idx}].results[{r_idx}] missing message.text.")
            if res.get("level") not in ("none", "note", "warning", "error"):
                errors.append(f"SARIF runs[{idx}].results[{r_idx}] invalid level {res.get('level')!r}.")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export CryptoGuard findings JSON to SARIF 2.1.0.")
    parser.add_argument("--findings", required=True, type=Path, help="Input canonical findings JSON.")
    parser.add_argument("--output", required=True, type=Path, help="Output SARIF 2.1.0 file path.")
    args = parser.parse_args(argv)
    if not args.findings.is_file():
        print(f"FAIL: findings file not found: {args.findings}", file=sys.stderr)
        return 2
    findings_doc = load_json(args.findings)
    sarif_doc = build_sarif_from_findings(findings_doc)
    errs = validate_sarif_data(sarif_doc)
    if errs:
        print("FAIL: generated SARIF failed validation:\n  " + "\n  ".join(errs), file=sys.stderr)
        return 1
    save_json(args.output, sarif_doc)
    print(f"Generated validated SARIF 2.1.0 output: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
