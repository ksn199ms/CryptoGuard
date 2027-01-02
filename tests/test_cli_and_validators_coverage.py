"""Regression and CLI/validator coverage tests across CryptoGuard entry points and helpers."""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import _common  # noqa: E402
import cryptoguard  # noqa: E402
import generate_cbom  # noqa: E402
import generate_sarif  # noqa: E402
import run_benchmark  # noqa: E402
import scanner_rules  # noqa: E402
import tls_scanner  # noqa: E402
import validate_inventory  # noqa: E402
import validate_skill  # noqa: E402
import verify_rule_consistency  # noqa: E402
import verify_semgrep_ci  # noqa: E402


class TestVerifySemgrepCI(unittest.TestCase):
    def test_missing_semgrep_binary_returns_2(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(shutil, "which", return_value=None), contextlib.redirect_stderr(buf):
            rc = verify_semgrep_ci.main(["--rules", str(REPO_ROOT / "rules")])
        self.assertEqual(rc, 2)
        self.assertIn("semgrep", buf.getvalue().lower())

    def test_validate_failure_returns_nonzero(self) -> None:
        buf = io.StringIO()
        bad = SimpleNamespace(returncode=3, stderr="bad yaml syntax", stdout="")
        with mock.patch.object(shutil, "which", return_value="/usr/bin/semgrep"):
            with mock.patch.object(subprocess, "run", return_value=bad), contextlib.redirect_stderr(buf):
                rc = verify_semgrep_ci.run_semgrep_ci_gate(REPO_ROOT / "rules")
        self.assertEqual(rc, 3)

    def test_happy_path_missed_and_false_positive(self) -> None:
        val_ok = SimpleNamespace(returncode=0, stderr="", stdout="valid")
        unsafe_hits = {
            "results": [
                {"path": fname, "check_id": f"rules.{expected}"}
                for fname, (_, expected) in verify_semgrep_ci._UNSAFE_SAMPLES.items()
            ],
            "errors": [],
        }
        safe_empty = {"results": [], "errors": []}

        def _fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            if "--validate" in cmd:
                return val_ok
            target = Path(cmd[-1]).name
            payload = unsafe_hits if target == "unsafe" else safe_empty
            return SimpleNamespace(returncode=1 if payload["results"] else 0, stdout=json.dumps(payload), stderr="")

        out = io.StringIO()
        with mock.patch.object(shutil, "which", return_value="/usr/bin/semgrep"):
            with mock.patch.object(subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(out):
                rc = verify_semgrep_ci.main(["--rules", str(REPO_ROOT / "rules")])
        self.assertEqual(rc, 0)
        self.assertIn("SEMGREP CI PASSED", out.getvalue())

        # Missed unsafe + false positive on safe -> exit 1
        unsafe_missing = {"results": [], "errors": []}
        safe_fp = {"results": [{"path": "py_safe.py", "check_id": "cses.fake", "start": {"line": 2}}], "errors": []}

        def _fake_fail(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            if "--validate" in cmd:
                return val_ok
            target = Path(cmd[-1]).name
            payload = unsafe_missing if target == "unsafe" else safe_fp
            return SimpleNamespace(returncode=1 if payload["results"] else 0, stdout=json.dumps(payload), stderr="")

        err = io.StringIO()
        with mock.patch.object(shutil, "which", return_value="/usr/bin/semgrep"):
            with mock.patch.object(subprocess, "run", side_effect=_fake_fail), contextlib.redirect_stderr(err):
                rc_fail = verify_semgrep_ci.run_semgrep_ci_gate(REPO_ROOT / "rules")
        self.assertEqual(rc_fail, 1)
        self.assertIn("Missed required Semgrep detections", err.getvalue())

    def test_semgrep_execution_error_caught_by_main(self) -> None:
        val_ok = SimpleNamespace(returncode=0, stderr="", stdout="")
        scan_err = SimpleNamespace(returncode=2, stdout="", stderr="fatal crash")

        def _fake_crash(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            return val_ok if "--validate" in cmd else scan_err

        err = io.StringIO()
        with mock.patch.object(shutil, "which", return_value="/usr/bin/semgrep"):
            with mock.patch.object(subprocess, "run", side_effect=_fake_crash), contextlib.redirect_stderr(err):
                rc = verify_semgrep_ci.main(["--rules", str(REPO_ROOT / "rules")])
        self.assertEqual(rc, 2)


class TestGenerateSarifAndValidateInventory(unittest.TestCase):
    def test_validate_sarif_data_error_branches(self) -> None:
        self.assertTrue(generate_sarif.validate_sarif_data(["not-a-dict"]))
        self.assertTrue(generate_sarif.validate_sarif_data({"version": "2.0.0", "runs": []}))
        self.assertTrue(generate_sarif.validate_sarif_data({"version": "2.1.0", "runs": ["bad"]}))
        errs = generate_sarif.validate_sarif_data(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {}},
                        "results": [
                            "bad-res",
                            {"ruleId": "", "message": {"text": ""}, "level": "fatal"},
                        ],
                    }
                ],
            }
        )
        self.assertTrue(any("driver.name" in e for e in errs))
        self.assertTrue(any("missing ruleId" in e for e in errs))
        self.assertTrue(any("invalid level" in e for e in errs))
        errs2 = generate_sarif.validate_sarif_data(
            {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CG"}}, "results": "bad"}]}
        )
        self.assertTrue(any("results must be a list" in e for e in errs2))

    def test_sarif_main_cli_and_blocked_notifications(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            missing = t / "nope.json"
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_missing = generate_sarif.main(["--findings", str(missing), "--output", str(t / "out.sarif")])
            self.assertEqual(rc_missing, 2)

            findings_doc = _common.load_json(REPO_ROOT / "examples" / "sample-findings" / "normalized-findings.json")
            findings_doc["scanner_errors"] = ["Simulated partial timeout"]
            f_path = t / "findings.json"
            out_sarif = t / "out.sarif"
            _common.save_json(f_path, findings_doc)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc_ok = generate_sarif.main(["--findings", str(f_path), "--output", str(out_sarif)])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_sarif.is_file())

            blocked_doc = generate_sarif.build_sarif_from_findings(
                {"findings": ["skip-non-dict"], "scanner_errors": ["Auth blocked"]},
                scan_metadata={"scan_status": "blocked", "errors": ["Scope expired"]},
            )
            inv = blocked_doc["runs"][0]["invocations"][0]
            self.assertFalse(inv["executionSuccessful"])
            self.assertEqual(len(inv["toolExecutionNotifications"]), 2)

            with mock.patch.object(generate_sarif, "validate_sarif_data", return_value=["forced err"]):
                with contextlib.redirect_stderr(io.StringIO()):
                    rc_bad = generate_sarif.main(["--findings", str(f_path), "--output", str(t / "bad.sarif")])
            self.assertEqual(rc_bad, 1)

    def test_validate_inventory_cli_and_error_paths(self) -> None:
        schema = _common.load_json(REPO_ROOT / "schemas" / "inventory.schema.json")
        self.assertTrue(validate_inventory.validate_inventory_data(["bad"], schema))

        sample_inv = _common.load_json(REPO_ROOT / "examples" / "sample-inventory" / "sample-inventory.json")
        dup_inv = copy.deepcopy(sample_inv)
        if len(dup_inv["components"]) >= 2:
            dup_inv["components"][1]["component_id"] = dup_inv["components"][0]["component_id"]
            errs = validate_inventory.validate_inventory_data(dup_inv, schema)
            self.assertTrue(any("duplicate component_id" in e for e in errs))

        leak_inv = copy.deepcopy(sample_inv)
        leak_inv["components"][0]["evidence"]["snippet_redacted"] = 'DB_PASSWORD="CANARY_LEAK_INV_123456"'
        leak_errs = validate_inventory.validate_inventory_data(leak_inv, schema)
        self.assertTrue(any("unredacted secret" in e for e in leak_errs))

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            valid_p = REPO_ROOT / "examples" / "sample-inventory" / "sample-inventory.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(validate_inventory.main(["--inventory", str(valid_p)]), 0)
            bad_p = t / "bad.json"
            _common.save_json(bad_p, leak_inv)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(validate_inventory.main(["--inventory", str(bad_p)]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(validate_inventory.main(["--inventory", str(t / "missing.json")]), 2)


class TestBenchmarkAndSkillAndRuleValidators(unittest.TestCase):
    def test_run_benchmark_paths_and_cli(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out_json:
            rc_json = run_benchmark.main(["--json"])
        self.assertEqual(rc_json, 0)
        parsed = json.loads(out_json.getvalue())
        self.assertGreater(parsed["tp"], 0)
        self.assertEqual(parsed["fp"], 0)

        with contextlib.redirect_stdout(io.StringIO()) as out_txt:
            rc_txt = run_benchmark.main([])
        self.assertEqual(rc_txt, 0)
        self.assertIn("Precision=", out_txt.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp)
            (bdir / "vuln.py").write_text("import hashlib\nd = hashlib.md5(b'a').hexdigest()\n", encoding="utf-8")
            (bdir / "safe.py").write_text("import hashlib\nd = hashlib.md5(b'b').hexdigest()\n", encoding="utf-8")
            manifest = {
                "benchmark_name": "mini",
                "expected_findings": [
                    {"file": "vuln.py", "line": 2, "rule_id": "cses.python.weak-hash-md5", "severity": "medium"},
                    {"file": "vuln.py", "line": 99, "rule_id": "cses.python.missing", "severity": "high"},
                ],
                "safe_controls": [
                    {"id": "S1", "file": "safe.py", "line": 2},
                ],
            }
            _common.save_json(bdir / "manifest.json", manifest)
            summary = run_benchmark.evaluate_independent_benchmark(bdir)
            self.assertGreaterEqual(summary["fn"], 1)
            self.assertEqual(summary["fp"], 1)

            with mock.patch.object(run_benchmark, "evaluate_independent_benchmark", return_value=summary):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(run_benchmark.main([]), 1)

    def test_validate_skill_error_branches_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Empty repo -> missing required files
            errs = validate_skill.validate_skill_repo(root)
            self.assertTrue(any("Missing required file" in e for e in errs))

            # Build full required files with deliberate defects
            for rel in validate_skill._REQUIRED_FILES:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("{}" if p.suffix == ".json" else "placeholder", encoding="utf-8")

            # SKILL.md > 500 lines + invalid frontmatter key + invalid name + empty desc + broken link
            long_lines = "\n".join(["line"] * 505)
            (root / "SKILL.md").write_text(
                "---\nname: INVALID_NAME\ndescription: ''\nextra_field: 1\n---\n[broken](missing/doc.md)\n" + long_lines,
                encoding="utf-8",
            )
            (root / "agents" / "openai.yaml").write_text("bad_yaml_root: []\n", encoding="utf-8")
            (root / "bad.json").write_text("{broken json", encoding="utf-8")
            (root / "bad.yaml").write_text(":\n  - [unclosed", encoding="utf-8")
            errs2 = validate_skill.validate_skill_repo(root)
            self.assertTrue(any("exceeds 500-line" in e for e in errs2))
            self.assertTrue(any("Unsupported SKILL.md frontmatter" in e for e in errs2))
            self.assertTrue(any("Invalid skill name" in e for e in errs2))
            self.assertTrue(any("Missing or empty description" in e for e in errs2))
            self.assertTrue(any("agents/openai.yaml" in e for e in errs2))
            self.assertTrue(any("Invalid JSON" in e for e in errs2))
            self.assertTrue(any("Broken relative link" in e for e in errs2))

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(validate_skill.main(["--root", str(root)]), 1)
                self.assertEqual(validate_skill.main(["--root", str(REPO_ROOT)]), 0)

    def test_verify_rule_consistency_error_branches(self) -> None:
        base_spec = scanner_rules.RuleSpec(
            rule_id="test.rule.1",
            title="",
            languages=(),
            severity="bogus_sev",
            confidence="bogus_conf",
            classification="invalid_cls",
            verification_status="needs_investigation",
            category="hash",
            algorithm="MD5",
            cwe_ids=(),
            standards_references=(),
            why_it_matters="",
            recommended_fix="",
            safer_example="",
            verification_method="verify",
            pattern=re.compile(r"foo"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            rdir = Path(tmp) / "rules"
            rdir.mkdir()
            (rdir / "empty.yaml").write_text("rules: []\n", encoding="utf-8")
            (rdir / "bad.yaml").write_text("rules:\n  - id: sem.1\n    languages: []\n    severity: INFO\n", encoding="utf-8")
            (rdir / "dup.yaml").write_text(
                "rules:\n"
                "  - id: sem.1\n    languages: [python]\n    message: msg\n    pattern: foo()\n"
                "    severity: WARNING\n    metadata:\n"
                "      short_title: t\n      classification: badcls\n      crypto_severity: high\n"
                "      confidence: badc\n      cwe: BAD\n      algorithm: AES\n"
                "      recommended_fix: fix\n      safer_example: safe\n",
                encoding="utf-8",
            )
            policy = {
                "rule_families": [
                    "not-a-dict",
                    {"builtin_id": "x"},
                    {
                        "family": "f1",
                        "builtin_id": "test.rule.1",
                        "semgrep_id": "sem.missing",
                        "severity": "high",
                        "builtin_severity": "low",
                        "cwe": "CWE-999",
                    },
                    {"family": "f1", "builtin_id": "missing.b", "semgrep_id": "sem.1", "severity": "low", "cwe": "CWE-327"},
                ]
            }
            res = verify_rule_consistency.check_rule_consistency(
                rules_dir=rdir,
                builtin_rules=(base_spec, base_spec),
                policy_override=policy,
            )
            self.assertFalse(res["ok"])
            joined = "\n".join(res["errors"])
            self.assertIn("Duplicate built-in rule_id", joined)
            self.assertIn("invalid severity", joined)
            self.assertIn("Duplicate Semgrep rule id", joined)
            self.assertIn("Duplicate policy family name", joined)

            empty_dir = Path(tmp) / "empty_rules"
            empty_dir.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify_rule_consistency.main([]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    verify_rule_consistency.main(
                        ["--rules-dir", str(empty_dir), "--policy", str(REPO_ROOT / "schemas" / "rule-policy.json")]
                    ),
                    1,
                )


class TestGenerateCbomAndCryptoGuardCLI(unittest.TestCase):
    def test_cbom_helper_variants_and_cli(self) -> None:
        # Exercise _resolve_cdx17_algorithm_family & _infer_nist_quantum_level across variants
        for alg, bits, mode, purpose in (
            ("ChaCha20-Poly1305", 256, None, "encryption"),
            ("DH-2048", 2048, None, "key-exchange"),
            ("RSA-PSS", 2048, None, "signature"),
            ("RSA-OAEP", 2048, None, "encryption"),
            ("RSA-PKCS1", 2048, None, "encryption"),
            ("RSA-PKCS1", 2048, None, "signature"),
            ("Ed25519", 256, None, "signature"),
            ("X25519", 256, None, "key-exchange"),
            ("ECDSA", 256, None, "signature"),
            ("SHA3-512", 512, None, "hashing"),
            ("SHA-384", 384, None, "hashing"),
            ("SHA-224", 224, None, "hashing"),
            ("AES-192-GCM", 192, "GCM", "encryption"),
            ("AES-128-GCM", 128, "GCM", "encryption"),
            ("UNKNOWN-ALGO", None, None, "other"),
        ):
            cls_info = generate_cbom.classify_algorithm(alg, key_size_bits=bits, mode=mode, purpose=purpose)
            fam = generate_cbom._resolve_algorithm_family(alg, cls_info)
            generate_cbom._resolve_cdx17_algorithm_family(alg, fam, cls_info, purpose)
            generate_cbom._infer_nist_quantum_level(alg, bits, mode)

        # Synthetic inventory covering certificate, key-material, unknown protocol, custom mode
        base_inv = _common.load_json(REPO_ROOT / "examples" / "sample-inventory" / "sample-inventory.json")
        rich_inv = copy.deepcopy(base_inv)
        template_item = copy.deepcopy(rich_inv["components"][0])
        comp_cert = copy.deepcopy(template_item)
        comp_cert["component_id"] = "inv-cert-1"
        comp_cert["cryptographic_purpose"] = "certificate"
        comp_cert["configuration"] = {"subject_name": "CN=demo", "issuer_name": "CN=ca"}
        comp_key = copy.deepcopy(template_item)
        comp_key["component_id"] = "inv-key-1"
        comp_key["cryptographic_purpose"] = "key-material"
        comp_key["parameters"] = {"key_size_bits": 256}
        comp_key["configuration"] = {"material_type": "private-key", "state": "active"}
        comp_proto = copy.deepcopy(template_item)
        comp_proto["component_id"] = "inv-proto-1"
        comp_proto["cryptographic_purpose"] = "transport-protocol"
        comp_proto["configuration"] = {"protocol_type": "quic-custom", "version": "1.0"}
        comp_mode = copy.deepcopy(template_item)
        comp_mode["component_id"] = "inv-mode-1"
        comp_mode["parameters"] = {"key_size_bits": 256, "mode": "cfb8", "parameter_set": "AES-256-CFB8"}
        rich_inv["components"].extend([comp_cert, comp_key, comp_proto, comp_mode])

        cbom = generate_cbom.build_cbom_from_inventory(rich_inv)
        asset_types = {c.get("cryptoProperties", {}).get("assetType") for c in cbom["components"] if c["type"] == "cryptographic-asset"}
        self.assertIn("certificate", asset_types)
        self.assertIn("related-crypto-material", asset_types)
        self.assertIn("protocol", asset_types)

        self.assertEqual(generate_cbom.validate_against_official_cyclonedx_schema(cbom, Path("/nonexistent/schema.json")), [])

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            inv_path = t / "inv.json"
            _common.save_json(inv_path, rich_inv)
            fake_schema = t / "bom.json"
            fake_schema.write_text("{}", encoding="utf-8")
            fake_err = SimpleNamespace(path=["components", 0], message="mock err")
            fake_mod = SimpleNamespace(Draft7Validator=lambda s: SimpleNamespace(iter_errors=lambda doc: [fake_err]))
            with mock.patch.dict(sys.modules, {"jsonschema": fake_mod}):
                verrs = generate_cbom.validate_against_official_cyclonedx_schema(cbom, fake_schema)
            self.assertEqual(verrs, ["['components', 0]: mock err"])

            out_dir = t / "out"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    generate_cbom.main(["--inventory", str(inv_path), "--output-dir", str(out_dir), "--format", "both"]),
                    0,
                )
            self.assertTrue((out_dir / "cbom.json").is_file())
            self.assertTrue((out_dir / "cbom.csv").is_file())

            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    generate_cbom.main(["--inventory", str(t / "missing.json"), "--output-dir", str(out_dir)]),
                    2,
                )

    def test_cryptoguard_cli_subcommands_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            proj = t / "proj"
            proj.mkdir()
            (proj / "app.py").write_text("import hashlib\nd = hashlib.sha256(b'ok').hexdigest()\n", encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()) as out_cls:
                self.assertEqual(cryptoguard.main(["classify", "ML-KEM-768"]), 0)
            self.assertIn("ML-KEM", out_cls.getvalue())

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cryptoguard.main(["validate", "--root", str(REPO_ROOT)]), 0)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cryptoguard.main(["validate", "--root", str(t / "empty_root")]), 1)

            findings_p = REPO_ROOT / "examples" / "sample-findings" / "normalized-findings.json"
            sarif_out = t / "cli.sarif"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cryptoguard.main(["sarif", "--findings", str(findings_p), "--output", str(sarif_out)]), 0)
            self.assertTrue(sarif_out.is_file())
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cryptoguard.main(["sarif", "--findings", str(t / "none.json"), "--output", str(sarif_out)]), 2)

            # Baseline & missing scope/baseline checks
            base_out = t / "baseline.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cryptoguard.main(["scan", str(proj), "--save-baseline", str(base_out)]), 0)
            self.assertTrue(base_out.is_file())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cryptoguard.main(["scan", str(proj), "--baseline", str(base_out)]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cryptoguard.main(["scan", str(proj), "--baseline", str(t / "no_base.json")]), 2)
                self.assertEqual(cryptoguard.main(["scan", str(proj), "--scope", str(t / "no_scope.yaml")]), 2)

            # Partial scan fails by default, passes with --allow-partial
            partial_proj = t / "partial_proj"
            partial_proj.mkdir()
            (partial_proj / "broken.py").write_text("if True print(1)\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cryptoguard.main(["scan", str(partial_proj)]), 2)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cryptoguard.main(["scan", str(partial_proj), "--allow-partial"]), 0)

            # Expired inline suppression fails CI unless --allow-expired-suppressions is set
            sup_proj = t / "sup_proj"
            sup_proj.mkdir()
            (sup_proj / "old_sup.py").write_text(
                "import hashlib\n"
                "# cryptoguard:ignore[cses.python.weak-hash-md5] -- Reason: legacy; expires=2020-01-01\n"
                "h = hashlib.md5(b'x').hexdigest()\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cryptoguard.main(["ci", str(sup_proj)]), 1)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cryptoguard.main(["ci", str(sup_proj), "--fail-on", "none", "--allow-expired-suppressions"]), 0)

            # tls-check missing scope
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cryptoguard.main(["tls-check", "--host", "example.com", "--port", "443", "--scope", str(t / "missing.yaml")]),
                    2,
                )


class TestTLSScannerEdgeBranches(unittest.TestCase):
    def test_extract_cert_metadata_and_cipher_inspection(self) -> None:
        self.assertIsNone(tls_scanner._extract_cert_metadata(None, verified=False))
        future_dt = (dt.datetime.now(tz=dt.timezone.utc) + dt.timedelta(days=10)).strftime("%b %d %H:%M:%S %Y GMT")
        meta = tls_scanner._extract_cert_metadata(
            {
                "subject": ((("commonName", "demo.example"),),),
                "issuer": ((("commonName", "CA"),),),
                "notBefore": "Jan 01 00:00:00 2026 GMT",
                "notAfter": future_dt,
                "subjectAltName": (("DNS", "demo.example"),),
            },
            verified=True,
        )
        assert meta is not None
        self.assertFalse(meta["expired"])
        self.assertGreaterEqual(meta["san_count"], 1)

        bad_meta = tls_scanner._extract_cert_metadata({"notAfter": "invalid-date"}, verified=False)
        assert bad_meta is not None
        self.assertIsNone(bad_meta["days_to_expiry"])

        # Cipher inspection variants
        self.assertIsNone(tls_scanner._inspect_negotiated_cipher("h:443", "TLSv1.3", None, "2026-01-01T00:00:00Z"))
        self.assertIsNone(
            tls_scanner._inspect_negotiated_cipher("h:443", "TLSv1.3", "TLS_AES_256_GCM_SHA384", "2026-01-01T00:00:00Z")
        )
        weak = tls_scanner._inspect_negotiated_cipher("h:443", "TLSv1.2", "TLS_RSA_WITH_NULL_SHA", "2026-01-01T00:00:00Z")
        assert weak is not None
        self.assertEqual(weak["severity"], "critical")
        non_pfs = tls_scanner._inspect_negotiated_cipher(
            "h:443", "TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256", "2026-01-01T00:00:00Z", is_offered_only=True
        )
        assert non_pfs is not None
        self.assertIn("OFFERED", non_pfs["finding_id"])

    def test_probe_tls_version_error_mapping_and_raw_sslv3(self) -> None:
        errors = [
            (ssl.SSLCertVerificationError("self signed"), "certificate_validation_error"),
            (ssl.SSLEOFError("eof"), "tls_handshake_eof"),
            (ssl.SSLError("unsupported protocol"), "tls_handshake_error"),
            (socket.gaierror("dns fail"), "dns_resolution_failed"),
            (TimeoutError("timed out"), "connection_timeout"),
            (ConnectionRefusedError("refused"), "connection_refused"),
            (OSError("net down"), "network_unreachable"),
        ]
        for exc, expected_type in errors:
            with mock.patch.object(tls_scanner, "_open_authorized_connection", side_effect=exc):
                res = tls_scanner._probe_tls_version(
                    "93.184.216.34",
                    443,
                    min_version=ssl.TLSVersion.TLSv1_3,
                    max_version=ssl.TLSVersion.TLSv1_3,
                    timeout=1.0,
                )
            self.assertEqual(res["error_type"], expected_type)

        # Raw SSLv3 probe branches
        class _FakeSock:
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = list(chunks)

            def __enter__(self) -> _FakeSock:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def settimeout(self, t: float) -> None:
                return None

            def sendall(self, data: bytes) -> None:
                return None

            def recv(self, n: int) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

        # SSLv3 ServerHello
        hdr_ssl3 = bytes([0x16, 0x03, 0x00, 0x00, 0x08])
        pay_ssl3 = bytes([0x02, 0x00, 0x00, 0x04, 0x03, 0x00, 0x00, 0x00])
        with mock.patch.object(tls_scanner, "_open_authorized_connection", return_value=_FakeSock([hdr_ssl3, pay_ssl3])):
            r_enabled = tls_scanner._raw_probe_sslv3("93.184.216.34", 443, timeout=1.0)
        assert r_enabled is not None
        self.assertEqual(r_enabled["status"], "enabled")

        # TLS alert 70 (protocol_version)
        hdr_alert = bytes([0x15, 0x03, 0x01, 0x00, 0x02])
        pay_alert = bytes([0x02, 70])
        with mock.patch.object(tls_scanner, "_open_authorized_connection", return_value=_FakeSock([hdr_alert, pay_alert])):
            r_disabled = tls_scanner._raw_probe_sslv3("93.184.216.34", 443, timeout=1.0)
        assert r_disabled is not None
        self.assertEqual(r_disabled["status"], "disabled")

        # Short response -> None
        with mock.patch.object(tls_scanner, "_open_authorized_connection", return_value=_FakeSock([b"\x15"])):
            self.assertIsNone(tls_scanner._raw_probe_sslv3("93.184.216.34", 443, timeout=1.0))

    def test_execute_authorized_probes_cert_error_and_near_expiry(self) -> None:
        p13_cert_err = {
            "connected": False,
            "negotiated_version": None,
            "error_type": "certificate_validation_error",
            "error_message": "unable to get local issuer certificate",
        }
        p13_unverified = {
            "connected": False,
            "negotiated_version": None,
            "error_type": "tls_handshake_error",
            "error_message": "tlsv1 alert protocol version",
        }
        p12_unverified = {
            "connected": True,
            "negotiated_version": "TLSv1.2",
            "cipher_name": "ECDHE-RSA-AES128-CBC-SHA",
            "cert_metadata": {"days_to_expiry": 10, "not_after": "soon"},
            "_live_socket": False,
            "offered_ciphers": ["ECDHE-RSA-AES128-CBC-SHA"],
            "error_type": None,
            "error_message": None,
        }
        with mock.patch.object(
            tls_scanner,
            "_probe_tls_version",
            side_effect=[p13_cert_err, p13_cert_err, p13_unverified, p12_unverified],
        ):
            with mock.patch.object(
                tls_scanner,
                "_probe_legacy_tls_version",
                side_effect=[
                    {"protocol": "SSLv3", "status": "not_testable_here", "error_message": "disabled"},
                    {"protocol": "TLSv1.0", "status": "enabled", "negotiated_version": "TLSv1.0", "cipher_name": "AES128-SHA"},
                    {"protocol": "TLSv1.1", "status": "disabled"},
                ],
            ):
                res = tls_scanner._execute_authorized_tls_probes(
                    host="demo.example",
                    port=443,
                    endpoint="demo.example:443",
                    ts="2027-01-02T00:00:00Z",
                    scope_res={"approved": True},
                    timeout=1.0,
                    cafile=None,
                )
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("cses.tls.certificate-validation", rule_ids)
        self.assertIn("cses.tls.tls13-not-supported", rule_ids)
        self.assertIn("cses.tls.deprecated-protocol-enabled", rule_ids)
        self.assertIn("cses.tls.weak-or-non-pfs-cipher", rule_ids)


class TestAstAndRedactionHelperBranches(unittest.TestCase):
    def test_ast_comment_stripping_python_errors_and_ruby(self) -> None:
        import ast_analyzer  # noqa: E402

        tok_err_src = "x = 'unterminated\ny = 1 # comment\n"
        cleaned, warns, malformed = ast_analyzer.strip_comments_with_diagnostics(tok_err_src, "python")
        self.assertTrue(malformed)
        self.assertTrue(any("tokenization" in w.lower() for w in warns))
        self.assertNotIn("comment", cleaned)

        syn_err_src = "if True print(1) # inline\n"
        cleaned2, warns2, malformed2 = ast_analyzer.strip_comments_with_diagnostics(syn_err_src, "python")
        self.assertTrue(malformed2)
        self.assertTrue(any("SyntaxError" in w for w in warns2))
        self.assertNotIn("inline", cleaned2)

        rb_src = "msg = \"keep # hash \\\"quote\\\"\" # strip me\n"
        rb_clean, rb_warns, rb_mal = ast_analyzer.strip_comments_with_diagnostics(rb_src, "ruby")
        self.assertFalse(rb_mal)
        self.assertEqual(rb_warns, [])
        self.assertIn("keep # hash", rb_clean)
        self.assertNotIn("strip me", rb_clean)

    def test_redaction_metadata_and_placeholder_guards(self) -> None:
        import redact_sensitive_output as rso  # noqa: E402

        self.assertTrue(rso._is_safe_placeholder_value(""))
        self.assertTrue(rso._is_safe_placeholder_value("${MY_SECRET}"))
        self.assertTrue(rso._is_safe_placeholder_value("CHANGE_ME"))
        self.assertTrue(rso._is_safe_placeholder_value("placeholder"))
        self.assertFalse(rso._is_safe_placeholder_value("realFakeTokenValue987"))

        self.assertTrue(rso._is_genuine_metadata_value("algorithm", "AES-256-GCM"))
        self.assertTrue(rso._is_genuine_metadata_value("token_endpoint", "https://auth.example.com/oauth/token"))
        self.assertTrue(rso._is_genuine_metadata_value("secret_path", "./secrets/key.pem"))
        self.assertTrue(rso._is_genuine_metadata_value("secret_env_var", "JWT_SIGNING_SECRET"))
        self.assertTrue(rso._is_genuine_metadata_value("api_key_header", "X-API-Key"))
        self.assertTrue(rso._is_genuine_metadata_value("public_key", "-----BEGIN PUBLIC KEY-----..."))
        self.assertTrue(rso._is_genuine_metadata_value("key_size_bits", 256))
        self.assertFalse(rso._is_genuine_metadata_value("key_size_bits", 999999))


if __name__ == "__main__":
    unittest.main()
