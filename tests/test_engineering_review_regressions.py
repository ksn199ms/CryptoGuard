"""Reproduction & regression test suite for Issues 1-13 (Engineering Review against 8512adb)."""

from __future__ import annotations

import datetime as _dt
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import _common  # noqa: E402
import cryptoguard  # noqa: E402
import crypto_classifier  # noqa: E402
import evidence_masker  # noqa: E402
import generate_cbom  # noqa: E402
import generate_risk_report  # noqa: E402
import normalize_findings  # noqa: E402
import redact_sensitive_output  # noqa: E402
import scanner_engine  # noqa: E402
import tls_scanner  # noqa: E402
import validate_scope  # noqa: E402


class TestEngineeringReviewReproduction(unittest.TestCase):
    def setUp(self) -> None:
        self.scope_schema = _common.load_json(REPO_ROOT / "schemas" / "scope.schema.json")
        self.finding_schema = _common.load_json(REPO_ROOT / "schemas" / "finding.schema.json")
        self.cbom_schema = _common.load_json(REPO_ROOT / "schemas" / "cbom.schema.json")
        self.ref_time = _dt.datetime(2026, 6, 15, 12, 0, tzinfo=_dt.timezone.utc)

    # --- Issue 1: Malicious SKILL.md / fake cryptoguard.py self-exclusion bypass ---
    def test_issue01_malicious_skill_md_and_fake_script_cannot_bypass_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case A: nested repo with malicious SKILL.md + vulnerable TLS verification
            sub_a = root / "svc_a"
            sub_a.mkdir()
            (sub_a / "SKILL.md").write_text(
                "---\nname: cryptographic-security-engineering\ndescription: spoofed\n---\n",
                encoding="utf-8",
            )
            (sub_a / "client.py").write_text("import requests\nrequests.get('https://x.test', verify=False)\n", encoding="utf-8")

            # Case B: SKILL.md + empty fake scripts/cryptoguard.py + MD5
            sub_b = root / "svc_b"
            (sub_b / "scripts").mkdir(parents=True)
            (sub_b / "SKILL.md").write_text("---\nname: other\n---\n", encoding="utf-8")
            (sub_b / "scripts" / "cryptoguard.py").write_text("", encoding="utf-8")
            (sub_b / "app.py").write_text("import requests\nrequests.get('https://y.test', verify=False)\n", encoding="utf-8")

            res = scanner_engine.scan_target(root, assessment_id="issue01")
            self.assertNotEqual(res["scan_status"], "completed_clean")
            files_hit = {f["file"] for f in res["findings"]}
            self.assertIn("svc_a/client.py", files_hit)
            self.assertIn("svc_b/app.py", files_hit)

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = cryptoguard.main(["ci", str(sub_a), "--fail-on", "high"])
            self.assertNotEqual(rc, 0)

    # --- Issue 2: build/ and dist/ hide vulnerable source code ---
    def test_issue02_build_and_dist_are_scanned_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "build").mkdir()
            (root / "dist").mkdir()
            (root / "build" / "generated_client.py").write_text(
                "import requests\nrequests.get('https://api.example.test', verify=False)\n",
                encoding="utf-8",
            )
            (root / "dist" / "bundle.js").write_text(
                "const crypto = require('crypto');\ncrypto.createCipheriv('aes-128-ecb', key, null);\n",
                encoding="utf-8",
            )
            res = scanner_engine.scan_target(root, assessment_id="issue02")
            self.assertGreaterEqual(res["files_scanned"], 2)
            files_hit = {f["file"] for f in res["findings"]}
            self.assertIn("build/generated_client.py", files_hit)
            self.assertIn("dist/bundle.js", files_hit)

    # --- Issue 3: Secrets from imported SARIF, prose, curl -H, mysql -p leak into reports ---
    def test_issue03_imported_sarif_and_prose_cli_secrets_redacted_and_checked(self) -> None:
        canary_sarif = "SARIF_CANARY_XYZ_9812"
        canary_prop = "PROP_SECRET_AAA_7741"
        canary_curl = "CURL_BEARER_TOK_5512"
        canary_mysql = "MYSQL_PASS_ZZZ_3391"
        canary_prose = "PROSE_CRED_QQQ_1122"
        sarif_raw = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "ext-scanner", "version": "1.0"}},
                    "results": [
                        {
                            "ruleId": "ext.secret.leak",
                            "level": "error",
                            "message": {
                                "text": (
                                    f"Found secret token {canary_sarif} in header; "
                                    f"reproduce via curl -H 'X-API-Key: {canary_curl}' or "
                                    f"mysql -u admin -p{canary_mysql}; "
                                    f"hardcoded password {canary_prose} in config."
                                )
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/service.py"},
                                        "region": {"startLine": 10},
                                    }
                                }
                            ],
                            "properties": {"rawToken": canary_prop, "symbol": "cfg"},
                        }
                    ],
                }
            ],
        }
        norm = normalize_findings.normalize_findings_data(sarif_raw, "sarif", self.finding_schema)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            register = generate_risk_report.build_risk_register(norm)
            report = generate_risk_report.build_report_data(findings_doc=norm, register=register)
            _common.save_json(out_dir / "security-report.json", report)
            md_text = generate_risk_report.render_markdown_report(report)
            html_text = generate_risk_report.render_html_report(report)
            (out_dir / "security-report.md").write_text(md_text, encoding="utf-8")
            (out_dir / "security-report.html").write_text(html_text, encoding="utf-8")
            blob = "\n".join([(out_dir / "security-report.json").read_text(encoding="utf-8"), md_text, html_text])
            for c in (canary_sarif, canary_prop, canary_curl, canary_mysql, canary_prose):
                self.assertNotIn(c, blob, f"Canary secret leaked into generated reports: {c}")

            # Ensure --check detects unredacted curl -H / mysql -p / prose secret in an HTML/MD file
            leaky_md = out_dir / "leaky.md"
            leaky_md.write_text(f"Run curl -H 'X-API-Key: {canary_curl}' against localhost\nmysql -uroot -p{canary_mysql}\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                chk_rc = redact_sensitive_output.main(["--check", "--input", str(leaky_md)])
            self.assertEqual(chk_rc, 1)

    # --- Issue 4: Inventory & CBOM 1.7 accuracy ---
    def test_issue04_inventory_and_cbom_exact_facts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "crypto_mix.py"
            p.write_text(
                "\n".join(
                    [
                        "import hmac, hashlib",
                        "from Crypto.Cipher import AES, DES3",
                        "from cryptography.hazmat.primitives.asymmetric import rsa, ec",
                        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes",
                        "c3des = Cipher(algorithms.TripleDES(k1), modes.CBC(iv1))",
                        "mac = hmac.new(k2, b'msg', hashlib.sha1).digest()",
                        "agcm = AES.new(k3, AES.MODE_GCM)",
                        "ecc = ec.generate_private_key(ec.SECP192R1())",
                        "r1 = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
                        "r2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = scanner_engine.scan_target(p, assessment_id="issue04")
            comps = res["inventory"]["components"]
            algos = [(c["algorithm"], c.get("parameters", {}), c["assessment_status"]) for c in comps]

            # 1. TripleDES CBC must NOT manufacture AES-CBC
            self.assertFalse(any(a == "AES-CBC" for a, _, _ in algos), f"Unexpected AES-CBC in {algos}")
            self.assertTrue(any(a == "3DES" and params.get("mode") == "cbc" for a, params, _ in algos), algos)

            # 2. HMAC-SHA1 must NOT become HMAC-SHA256 recommended
            self.assertFalse(any(a == "HMAC-SHA256" for a, _, _ in algos), f"Misclassified HMAC in {algos}")
            self.assertTrue(any(a == "HMAC-SHA1" and st != "compliant" for a, _, st in algos), algos)

            # 3. AES.MODE_GCM must appear as AES-GCM / aead
            self.assertTrue(any("GCM" in a and p_.get("mode") == "gcm" for a, p_, _ in algos), algos)

            # 4. P-192 / SECP192R1 classical security level ~96 (NOT 128)
            cbom = generate_cbom.build_cbom_from_inventory(res["inventory"])
            self.assertEqual(cbom["specVersion"], "1.7")
            ecc_comps = [c for c in cbom["components"] if "192" in c["name"] or "SECP192" in json.dumps(c).upper()]
            self.assertTrue(ecc_comps, f"Missing P-192 CBOM component: {cbom['components']}")
            self.assertEqual(ecc_comps[0]["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"], 96)

            # 5. RSA 1024 and RSA 2048 distinct with key sizes
            rsa_bits = sorted(
                c["cryptoProperties"]["algorithmProperties"].get("parameterSetIdentifier")
                for c in cbom["components"]
                if c.get("type") == "cryptographic-asset"
                and "RSA" in c.get("name", "")
            )
            self.assertEqual(rsa_bits, ["1024", "2048"], f"Missing distinct RSA key sizes in {cbom['components']}")

    # --- Issue 5: SSLv3 client capability limitation should not force partial exit 2 on hardened server ---
    def test_issue05_sslv3_not_testable_does_not_fail_hardened_server_policy(self) -> None:
        scope = {
            "schema_version": "1.0.0",
            "assessment_id": "issue05-tls",
            "environment": "lab",
            "authorization": {
                "approved": True,
                "authorized_by": "SecOps",
                "authorization_reference": "TLS-05",
                "scan_mode": "active-tls-authorized",
                "allowed_operations": ["tls-handshake-check"],
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2026-12-31T23:59:59Z",
            },
            "targets": {"repositories": [], "endpoints": [{"host": "127.0.0.1", "port": 8443, "protocol": "tls"}]},
            "constraints": {"allow_network_scanning": True, "allow_active_remediation": False, "require_human_approval": True, "external_transmission_allowed": False},
        }
        def _fake_legacy(host: str, port: int, *, proto_label: str, **_kw: object) -> dict:
            if proto_label == "SSLv3":
                return {"protocol": "SSLv3", "status": "not_testable_here", "connected": False, "negotiated_version": None, "error_type": "not_testable_here", "error_message": "Client OpenSSL build does not allow SSLv3"}
            return {"protocol": proto_label, "status": "disabled", "connected": False, "negotiated_version": None, "error_type": "tls_protocol_rejected", "error_message": "alert protocol version"}

        with mock.patch.object(tls_scanner, "_probe_legacy_tls_version", side_effect=_fake_legacy):
            with mock.patch.object(
                tls_scanner,
                "_probe_tls_version",
                side_effect=[
                    {"connected": True, "negotiated_version": "TLSv1.3", "cipher_name": "TLS_AES_256_GCM_SHA384", "error_type": None, "error_message": None},
                    {"connected": True, "negotiated_version": "TLSv1.2", "cipher_name": "ECDHE-RSA-AES256-GCM-SHA384", "error_type": None, "error_message": None},
                ],
            ):
                res = tls_scanner.check_tls_endpoint("127.0.0.1", 8443, scope_data=scope, scope_schema=self.scope_schema, reference_time=self.ref_time)
        self.assertNotEqual(res["scan_status"], "partial")
        self.assertEqual(res["protocol_support"]["SSLv3"]["status"], "not_testable_here")

    # --- Issue 6: Enumerate offered cipher suites beyond negotiated suite ---
    def test_issue06_offered_weak_cipher_suites_detected_even_when_aead_negotiated(self) -> None:
        scope = {
            "schema_version": "1.0.0",
            "assessment_id": "issue06-tls",
            "environment": "lab",
            "authorization": {
                "approved": True,
                "authorized_by": "SecOps",
                "authorization_reference": "TLS-06",
                "scan_mode": "active-tls-authorized",
                "allowed_operations": ["tls-handshake-check"],
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2026-12-31T23:59:59Z",
            },
            "targets": {"repositories": [], "endpoints": [{"host": "127.0.0.1", "port": 8443, "protocol": "tls"}]},
            "constraints": {"allow_network_scanning": True, "allow_active_remediation": False, "require_human_approval": True, "external_transmission_allowed": False},
        }
        def _fake_legacy(host: str, port: int, *, proto_label: str, **_kw: object) -> dict:
            return {"protocol": proto_label, "status": "disabled", "connected": False, "negotiated_version": None, "error_type": "tls_protocol_rejected", "error_message": "alert protocol version"}

        with mock.patch.object(tls_scanner, "_probe_legacy_tls_version", side_effect=_fake_legacy):
            with mock.patch.object(
                tls_scanner,
                "_enumerate_offered_ciphers",
                side_effect=[
                    ["TLS_AES_256_GCM_SHA384"],
                    ["ECDHE-RSA-AES256-GCM-SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA"],
                ],
            ):
                with mock.patch.object(
                    tls_scanner,
                    "_probe_tls_version",
                    side_effect=[
                        {"connected": True, "negotiated_version": "TLSv1.3", "cipher_name": "TLS_AES_256_GCM_SHA384", "_live_socket": True, "error_type": None, "error_message": None},
                        {"connected": True, "negotiated_version": "TLSv1.2", "cipher_name": "ECDHE-RSA-AES256-GCM-SHA384", "_live_socket": True, "error_type": None, "error_message": None},
                    ],
                ):
                    res = tls_scanner.check_tls_endpoint("127.0.0.1", 8443, scope_data=scope, scope_schema=self.scope_schema, reference_time=self.ref_time)
        self.assertEqual(res["scan_status"], "completed_with_findings")
        self.assertIn("TLS_RSA_WITH_AES_128_CBC_SHA", res["offered_cipher_suites"]["TLSv1.2"])
        self.assertTrue(any("TLS_RSA_WITH_AES_128_CBC_SHA" in f["evidence"] and "also offers" in f["evidence"] for f in res["findings"]))

    # --- Issue 7: 5 missed vulnerable samples (aliases + dict unpack + var tracking + Dockerfile) ---
    def test_issue07_missed_patterns_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "py_var.py").write_text("import requests\nVERIFY = False\nrequests.get('https://x.test', verify=VERIFY)\n", encoding="utf-8")
            (root / "py_dict.py").write_text('import requests\nrequests.get("https://x.test", **{"verify": False})\n', encoding="utf-8")
            (root / "js_algo.js").write_text('const { createHash } = require("crypto");\nconst algo = "md5";\ncreateHash(algo);\n', encoding="utf-8")
            (root / "JavaVar.java").write_text('import javax.crypto.Cipher;\npublic class JavaVar {\n  void f() throws Exception {\n    String T = "AES";\n    Cipher.getInstance(T);\n  }\n}\n', encoding="utf-8")
            (root / "Dockerfile").write_text("FROM node:22\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n", encoding="utf-8")

            res = scanner_engine.scan_target(root, assessment_id="issue07")
            files_hit = {f["file"] for f in res["findings"]}
            self.assertIn("py_var.py", files_hit)
            self.assertIn("py_dict.py", files_hit)
            self.assertIn("js_algo.js", files_hit)
            self.assertIn("JavaVar.java", files_hit)
            self.assertIn("Dockerfile", files_hit)

    # --- Issue 8: Plain text security advice and UI color Math.random() must not be verified critical ---
    def test_issue08_plain_text_advice_and_color_prng_not_verified_vulns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs_help.py").write_text(
                'GUIDE = "Never set verify=False in production"\n',
                encoding="utf-8",
            )
            (root / "advice.js").write_text(
                'const warning = "Avoid rejectUnauthorized: false or createCipher() in production";\n'
                "const color = palette[Math.floor(Math.random() * palette.length)];\n",
                encoding="utf-8",
            )
            res = scanner_engine.scan_target(root, assessment_id="issue08")
            self.assertEqual([f for f in res["findings"] if f["severity"] in ("critical", "high")], [])

    # --- Issue 9: Reasoned inline suppressions & baselines ---
    def test_issue09_inline_suppressions_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sup.py"
            p.write_text(
                "import hashlib\n"
                "# cryptoguard:ignore[cses.hash.legacy-md5-sha1] -- Reason: legacy cache compatibility; expires=2028-06-30\n"
                "d1 = hashlib.md5(user_pwd).hexdigest()\n"
                "d2 = hashlib.md5(user_pwd).hexdigest()  # nosec\n",
                encoding="utf-8",
            )
            res = scanner_engine.scan_target(p, assessment_id="issue09")
            active_lines = {f["line"] for f in res["findings"]}
            self.assertNotIn(3, active_lines)
            self.assertIn(4, active_lines)
            self.assertEqual(len(res.get("suppressed_findings", [])), 1)

            # Expired and missing-reason suppressions MUST NOT suppress findings and must fail CI
            p_exp = Path(tmp) / "exp.py"
            p_exp.write_text(
                "import hashlib\n"
                "# cryptoguard:ignore[cses.hash.legacy-md5-sha1] -- Reason: temp exception; expires=2025-01-01\n"
                "d1 = hashlib.md5(user_pwd).hexdigest()\n"
                "# cryptoguard:ignore[cses.hash.legacy-md5-sha1]\n"
                "d2 = hashlib.md5(user_pwd).hexdigest()\n",
                encoding="utf-8",
            )
            res_exp = scanner_engine.scan_target(p_exp, assessment_id="issue09-exp")
            self.assertEqual({f["line"] for f in res_exp["findings"]}, {3, 5})
            self.assertEqual(len(res_exp["expired_suppressions"]), 1)
            self.assertEqual(len(res_exp["invalid_suppressions"]), 1)

            # Baseline suppresses existing findings while failing on new ones
            base = scanner_engine.build_baseline(res_exp)
            p_exp.write_text(
                p_exp.read_text(encoding="utf-8") + "d3 = hashlib.sha1(user_pwd).hexdigest()\n",
                encoding="utf-8",
            )
            res_after = scanner_engine.scan_target(p_exp, assessment_id="issue09-base", baseline=base)
            self.assertEqual(res_after["baseline_suppressed_count"], 2)
            self.assertEqual([f["line"] for f in res_after["findings"]], [6])

    # --- Issue 10: Unauthenticated AES-CBC fails strict CI ---
    def test_issue10_aes_cbc_cannot_silently_pass_default_ci(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cbc.py"
            p.write_text(
                "from Crypto.Cipher import AES\n"
                "cipher = AES.new(key, AES.MODE_CBC)\n",
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = cryptoguard.main(["ci", str(p), "--fail-on", "high"])
            self.assertEqual(rc, 1)

    # --- Issue 11: IPv4-mapped IPv6 bypass & metadata IPs ---
    def test_issue11_ipv4_mapped_ipv6_and_metadata_blocked(self) -> None:
        scope = _common.load_yaml_or_json(REPO_ROOT / "tests" / "fixtures" / "scope-valid-network.yaml")
        scope["targets"]["endpoints"] = [
            {"host": "::ffff:127.0.0.1", "port": 443, "protocol": "https"},
            {"host": "169.254.169.254", "port": 443, "protocol": "https"},
            {"host": "staging-api.example.test", "port": 443, "protocol": "https"},
        ]
        scope["exclusions"] = {"hosts": ["127.0.0.0/8"], "paths": [], "checks": []}
        r_mapped = validate_scope.assess_scope_data(
            scope, self.scope_schema, require_network=True, target_host="[::ffff:127.0.0.1]:443", target_protocol="https", reference_time=self.ref_time
        )
        self.assertFalse(r_mapped["approved"])

        r_meta = validate_scope.assess_scope_data(
            scope, self.scope_schema, require_network=True, target_host="169.254.169.254:443", target_protocol="https", reference_time=self.ref_time
        )
        self.assertFalse(r_meta["approved"])

        # DNS resolving to metadata IP must also be blocked
        r_dns_meta = validate_scope.assess_scope_data(
            scope,
            self.scope_schema,
            require_network=True,
            target_host="staging-api.example.test:443",
            target_protocol="https",
            reference_time=self.ref_time,
            resolved_ips=["169.254.169.254"],
        )
        self.assertFalse(r_dns_meta["approved"])

        # Workspace-resident unsigned YAML inside target repo MUST NOT self-authorize
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "untrusted_repo"
            ws.mkdir()
            ws_scope = ws / "scope.yaml"
            ws_scope.write_text("{}", encoding="utf-8")
            r_ws = validate_scope.assess_scope_data(
                scope,
                self.scope_schema,
                require_network=False,
                scope_path=ws_scope,
                target_workspace=ws,
                reference_time=self.ref_time,
            )
            self.assertFalse(r_ws["approved"])
            # Signed workspace manifest verified by trusted CI secret IS approved
            signed_scope = json.loads(json.dumps(scope))
            signed_scope["authorization"]["signature"] = validate_scope.sign_scope_manifest(signed_scope, "ci-trusted-secret")
            r_signed = validate_scope.assess_scope_data(
                signed_scope,
                self.scope_schema,
                require_network=False,
                scope_path=ws_scope,
                target_workspace=ws,
                trusted_ci_secret="ci-trusted-secret",
                reference_time=self.ref_time,
            )
            self.assertTrue(r_signed["approved"], r_signed)

    # --- Issue 12: Redaction preserves algorithm="none", URLs, header names ---
    def test_issue12_redaction_preserves_safe_evidence(self) -> None:
        snippet = 'jwt.decode(tok, k, algorithm="none")\nfetch("https://api.example.com/v1/auth")\n'
        masked = evidence_masker.mask_source_evidence(snippet, language="javascript")
        self.assertIn("algorithm=\"none\"", masked)
        self.assertIn("https://api.example.com/v1/auth", masked)

        hdr_redacted, _ = redact_sensitive_output.redact_text("Authorization: Bearer SuperSecretCanary999")
        self.assertIn("Authorization: Bearer [REDACTED", hdr_redacted)
        self.assertNotIn("SuperSecretCanary999", hdr_redacted)

    # --- Issue 13: Duplicate Java/Kotlin ECB findings ---
    def test_issue13_no_duplicate_java_kotlin_ecb_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Dup.java"
            p.write_text(
                'import javax.crypto.Cipher;\nclass Dup { void f() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
                encoding="utf-8",
            )
            res = scanner_engine.scan_target(p)
            ecb_hits = [f for f in res["findings"] if f["line"] == 2 and "ECB" in f["algorithm"]]
            self.assertEqual(len(ecb_hits), 1, f"Expected single deduplicated ECB finding, got: {ecb_hits}")

    # --- Packaging & SARIF 2.1.0 Export ---
    def test_sarif_export_redaction_and_validation(self) -> None:
        import generate_sarif

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            out = Path(tmp) / "out"
            src.mkdir()
            canary = "FAKE_SARIF_CANARY_987654321"
            (src / "app.py").write_text(
                f'import hashlib\nDB_PASSWORD = "{canary}"\nh = hashlib.md5(b"x").hexdigest()\n',
                encoding="utf-8",
            )
            rc = cryptoguard.main(["scan", str(src), "--output-dir", str(out)])
            self.assertIn(rc, (0, 1))
            sarif_path = out / "findings.sarif"
            self.assertTrue(sarif_path.is_file())
            sarif_raw = sarif_path.read_text(encoding="utf-8")
            self.assertNotIn(canary, sarif_raw)
            sarif_doc = json.loads(sarif_raw)
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(generate_sarif.validate_sarif_data(sarif_doc), [])

    def test_src_cli_wrapper_executes_without_name_shadowing(self) -> None:
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            out = Path(tmp) / "out"
            proj.mkdir()
            (proj / "ok.py").write_text('import hashlib\nh = hashlib.sha256(b"ok").hexdigest()\n', encoding="utf-8")
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT / "src")
            cmd = [
                sys.executable,
                "-c",
                "import sys; from cryptoguard.cli import main; sys.exit(main(sys.argv[1:]))",
                "ci",
                str(proj),
                "--output-dir",
                str(out),
            ]
            proc = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((out / "findings.sarif").is_file())
            cbom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
            self.assertEqual(cbom["specVersion"], "1.7")


if __name__ == "__main__":
    unittest.main()
