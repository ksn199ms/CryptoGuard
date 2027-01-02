#!/usr/bin/env python3
"""Real local static cryptographic & secret scanning engine for CryptoGuard.

Executes modular rules across 14 languages plus config/env files, strips
comments cleanly while preserving line numbers, builds an automated
cryptographic usage inventory (both safe and unsafe usages), scrubs all
evidence via redact_sensitive_output, and tracks honest execution states.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any

from _common import REPO_ROOT, utc_now_iso
from ast_analyzer import extract_logical_statements_with_diagnostics, strip_comments_with_diagnostics
from crypto_classifier import classify_algorithm
from evidence_masker import mask_source_evidence
from redact_sensitive_output import redact_context_snippet, redact_secret_line_literals, redact_text, safe_exception_message
from scanner_rules import RuleSpec, build_rule_registry


_EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".dart": "dart",
    ".conf": "config",
    ".cfg": "config",
    ".ini": "config",
    ".properties": "config",
    ".env": "env",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".tf": "terraform",
    ".tfvars": "terraform",
    ".xml": "xml",
    ".gradle": "gradle",
    ".key": "key",
    ".pem": "key",
}

_MAX_SCAN_FILE_BYTES = 2_000_000
_MAX_SCAN_LINE_CHARS = 8192
_MAX_WALK_ENTRIES = 50_000

_LOCKFILE_NAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "cargo.lock",
    "poetry.lock",
    "pipfile.lock",
    "gemfile.lock",
    "pubspec.lock",
}

_DOC_ASSET_SUFFIXES = {".md", ".txt", ".csv", ".html", ".htm", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".ico", ".woff", ".woff2"}

_DEFAULT_SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}

_PRIORITY_FOR_SEV = {
    "critical": "p0_immediate",
    "high": "p1_urgent",
    "medium": "p2_planned",
    "low": "p3_monitor",
    "informational": "informational",
    "needs_investigation": "p2_planned",
}

# Safe & general cryptographic usage inventory detectors (construct-verified, avoiding cross-primitive guessing)
_INVENTORY_PATTERNS: tuple[tuple[str, str, str, str | None, str | None, re.Pattern[str]], ...] = (
    ("AES-256-GCM", "authenticated-encryption", "cryptography/AEAD", "gcm", "256", re.compile(r"(?i)(?:aes-256-gcm|Aes256Gcm|EVP_aes_256_gcm)")),
    ("AES-192-GCM", "authenticated-encryption", "AEAD", "gcm", "192", re.compile(r"(?i)(?:aes-192-gcm|EVP_aes_192_gcm)")),
    ("AES-128-GCM", "authenticated-encryption", "AEAD", "gcm", "128", re.compile(r"(?i)(?:aes-128-gcm|EVP_aes_128_gcm)")),
    ("AES-GCM", "authenticated-encryption", "cryptography/AEAD", "gcm", None, re.compile(r"(?i)(?:\bAESGCM\b|AES\.MODE_GCM|AES/GCM/NoPadding|AES\.GCM|AESMode\.gcm|GCMBlockCipher|new\s+AesGcm|algorithms\.AES\b[^;\n]*modes\.GCM\b)")),
    ("AES-128-ECB", "encryption", "BlockCipher", "ecb", "128", re.compile(r"(?i)(?:aes-128-ecb|EVP_aes_128_ecb)")),
    ("AES-256-ECB", "encryption", "BlockCipher", "ecb", "256", re.compile(r"(?i)(?:aes-256-ecb|EVP_aes_256_ecb)")),
    ("AES-ECB", "encryption", "BlockCipher", "ecb", None, re.compile(r"(?i)(?:AES\.MODE_ECB|algorithms\.AES\b[^;\n]*modes\.ECB\b|Cipher\.getInstance\s*\(\s*\"AES(?:/ECB/[^\"]*)?\"|CipherMode\.ECB|AESMode\.ecb|ECBBlockCipher|kCCOptionECBMode)")),
    ("AES-256-CBC", "encryption", "BlockCipher", "cbc", "256", re.compile(r"(?i)aes-256-cbc|EVP_aes_256_cbc|Aes256Cbc")),
    ("AES-128-CBC", "encryption", "BlockCipher", "cbc", "128", re.compile(r"(?i)aes-128-cbc|EVP_aes_128_cbc|Aes128Cbc")),
    ("AES-CBC", "encryption", "BlockCipher", "cbc", None, re.compile(r"(?i)(?:AES\.MODE_CBC|algorithms\.AES\b[^;\n]*modes\.CBC\b|Cipher\.getInstance\s*\(\s*\"AES/CBC/|CipherMode\.CBC)")),
    ("ChaCha20-Poly1305", "authenticated-encryption", "AEAD", None, "256", re.compile(r"(?i)ChaCha20Poly1305|ChaChaPoly|EVP_chacha20_poly1305|chacha20-poly1305")),
    ("DES", "encryption", "BlockCipher", None, "56", re.compile(r"(?i)\b(?:DES\.new|EVP_des_(?!ede3)|Cipher\.getInstance\s*\(\s*\"DES/)")),
    ("3DES", "encryption", "BlockCipher", None, "168", re.compile(r"(?i)(?:\b(?:DES3\.new|DES3|3DES|DES-EDE3(?:-CBC|-ECB)?|DESede|EVP_des_ede3|TripleDES|Triple-DES)\b|createCipheriv\s*\(\s*['\"]des-ede3)")),
    ("RC4", "encryption", "StreamCipher", None, None, re.compile(r"(?i)\b(?:ARC4|rc4\.NewCipher|EVP_rc4|Cipher\.getInstance\s*\(\s*\"(?:RC4|ARCFOUR))")),
    ("ML-KEM-768", "key-encapsulation", "PQC-KEM", None, "ML-KEM-768", re.compile(r"(?i)mlkem\.GenerateKey768|X25519MLKEM768|ML-KEM-768")),
    ("ML-KEM-512", "key-encapsulation", "PQC-KEM", None, "ML-KEM-512", re.compile(r"(?i)ML-KEM-512")),
    ("ML-KEM-1024", "key-encapsulation", "PQC-KEM", None, "ML-KEM-1024", re.compile(r"(?i)ML-KEM-1024|SecP384r1MLKEM1024")),
    ("ML-DSA-65", "digital-signature", "PQC-Sig", None, "ML-DSA-65", re.compile(r"(?i)ML-DSA-65")),
    ("SLH-DSA", "digital-signature", "PQC-Sig", None, None, re.compile(r"(?i)SLH-DSA(?:-\d+[sf])?")),
    ("X25519", "key-exchange", "Asymmetric", None, "255", re.compile(r"\b(?:X25519|x25519\.|curve25519\.X25519|X25519PrivateKey)\b")),
    ("X448", "key-exchange", "Asymmetric", None, "448", re.compile(r"\b(?:X448|x448\.|X448PrivateKey)\b")),
    ("ECDH", "key-exchange", "Asymmetric", None, None, re.compile(r"\b(?:ECDHE?|ec\.ECDH|crypto\.createECDH|KeyAgreement\.getInstance\s*\(\s*\"ECDH\"|ecdh\.)\b")),
    ("DH", "key-exchange", "Asymmetric", None, None, re.compile(r"\b(?:DiffieHellman|createDiffieHellman|KeyAgreement\.getInstance\s*\(\s*\"DH\"|dh\.generate_parameters)\b")),
    ("Ed25519", "digital-signature", "Asymmetric", None, "255", re.compile(r"\b(?:Ed25519|ed25519\.|Ed25519PrivateKey|Signature\.getInstance\s*\(\s*\"Ed25519\")\b")),
    ("Ed448", "digital-signature", "Asymmetric", None, "448", re.compile(r"\b(?:Ed448|ed448\.|Ed448PrivateKey|Signature\.getInstance\s*\(\s*\"Ed448\")\b")),
    ("ECDSA", "digital-signature", "Asymmetric", None, None, re.compile(r"(?i)\b(?:ECDSA|ec\.ECDSA|SHA(?:1|224|256|384|512)withECDSA|ecdsa-with-SHA(?:1|224|256|384|512)|ecdsa\.Sign|Signature\.getInstance\s*\(\s*\"[^\"]*ECDSA[^\"]*\"|ec\.generate_private_key|ECDsa\.Create)\b")),
    ("DSA", "digital-signature", "Asymmetric", None, None, re.compile(r"(?i)\b(?:SHA\d*withDSA|dsa_with_SHA\d+|dsa-with-SHA\d+|Signature\.getInstance\s*\(\s*\"[^\"]*\bDSA[^\"]*\"|dsa\.generate_private_key|DSACryptoServiceProvider)\b")),
    ("RSA", "digital-signature", "Asymmetric", None, None, re.compile(r"(?i)\b(?:rsa\.generate_private_key|rsa\.GenerateKey|RSA\.Create|RSAKeyPairGenerator|RSACryptoServiceProvider|KeyPairGenerator\.getInstance\s*\(\s*\"RSA\"|(?:MD5|SHA(?:1|224|256|384|512))withRSA(?:Encryption)?|Signature\.getInstance\s*\(\s*\"[^\"]*RSA[^\"]*\"|RSASSA-PSS|RSA/ECB/PKCS1Padding|RSA_PKCS1_PADDING)\b")),
    ("Argon2id", "key-derivation", "Argon2id", None, None, re.compile(r"(?i)PASSWORD_ARGON2ID|Argon2id|argon2\.PasswordHasher")),
    ("HKDF-SHA256", "key-derivation", "HKDF", None, None, re.compile(r"(?i)\bHKDF\s*\(|hkdf\.New")),
    ("PBKDF2", "key-derivation", "PBKDF2", None, None, re.compile(r"(?i)\b(?:pbkdf2_hmac|pbkdf2Sync|PBKDF2HMAC|pbkdf2\.Key|Rfc2898DeriveBytes|PBKDF2WithHmac)")),
    ("bcrypt", "key-derivation", "bcrypt", None, None, re.compile(r"(?i)\b(?:bcrypt\.(?:hashpw|gensalt|hash|genSalt)|PASSWORD_BCRYPT|BCrypt::Password)\b")),
    ("scrypt", "key-derivation", "scrypt", None, None, re.compile(r"(?i)\b(?:hashlib\.scrypt|crypto\.scrypt|scrypt\.Key)\b")),
    ("HMAC", "message-authentication", "HMAC", None, None, re.compile(r"(?i)\b(?:hmac\.new|createHmac|hmac\.New|HmacSHA(?:1|256|384|512)|HMACSHA(?:1|256|384|512)|HmacMD5|HMACMD5)\b")),
    ("SHA-512", "hashing", "Hash", None, None, re.compile(r"(?i)(?:hashlib\.sha512|SHA512\.HashData|MessageDigest\.getInstance\s*\(\s*\"SHA-512\"|sha512\.|sha2::Sha512|crypto\.createHash\s*\(\s*['\"]sha512['\"])")),
    ("SHA-384", "hashing", "Hash", None, None, re.compile(r"(?i)(?:hashlib\.sha384|SHA384\.HashData|MessageDigest\.getInstance\s*\(\s*\"SHA-384\"|sha384\.|sha2::Sha384|crypto\.createHash\s*\(\s*['\"]sha384['\"])")),
    ("SHA-256", "hashing", "Hash", None, None, re.compile(r"(?i)(?:hashlib\.sha256|SHA256\.HashData|MessageDigest\.getInstance\s*\(\s*\"SHA-256\"|SHA256\.hash|sha2::Sha256|crypto\.createHash\s*\(\s*['\"]sha256['\"])")),
    ("SHA-1", "hashing", "Hash", None, None, re.compile(r"(?i)(?:hashlib\.sha1|SHA1\.Create|MessageDigest\.getInstance\s*\(\s*\"SHA-?1\"|sha1\.(?:Sum|New)|EVP_sha1|crypto\.createHash\s*\(\s*['\"]sha1['\"])")),
    ("MD5", "hashing", "Hash", None, None, re.compile(r"(?i)(?:hashlib\.md5|MD5\.Create|MessageDigest\.getInstance\s*\(\s*\"MD5\"|md5\.(?:Sum|New)|EVP_md5|crypto\.createHash\s*\(\s*['\"]md5['\"])")),
    ("CSPRNG", "random-generation", "OS-CSPRNG", None, None, re.compile(r"\b(?:secrets\.token_bytes|os\.urandom|crypto\.randomBytes|SecureRandom|rand\.Read|OsRng|RAND_bytes|RandomNumberGenerator\.Fill|random_bytes|IV\.fromSecureRandom|Random\.secure)\b")),
)
_INVENTORY_PREFILTER_RE = re.compile(
    r"(?i)(?:aes|chacha|des|rc4|arc4|ml-?kem|ml-?dsa|slh-?dsa|x25519|x448|ecdh|dh|ed25519|ed448|ecdsa|ec\.generate|dsa|rsa|argon2|hkdf|pbkdf2|bcrypt|scrypt|hmac|sha|md5|rand|rng|token_bytes|secure)"
)


def _detect_language(path: Path) -> str | None:
    name = path.name.lower()
    if name in _LOCKFILE_NAMES or name.endswith(".lock"):
        return None
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    if name == ".env" or name.startswith(".env."):
        if name == ".env.example":
            return None
        return "env"
    return _EXT_TO_LANG.get(path.suffix.lower())


def _discover_installed_skill_dirs(root_base: Path) -> list[Path]:
    """Exclude ONLY CryptoGuard's own independently resolved repository root when nested inside root_base.

    Never trust target repository names, SKILL.md files, metadata, or scripts to establish
    scanner identity (Issue 1). Any target-controlled exclusions must come from explicit scope/CLI rules.
    """
    resolved_root = root_base.resolve()
    own_repo = REPO_ROOT.resolve()
    if own_repo == resolved_root:
        return []
    try:
        own_repo.relative_to(resolved_root)
    except ValueError:
        return []
    if own_repo.is_symlink():
        return []
    return [own_repo]


def _load_gitignore_patterns(root_base: Path) -> list[str]:
    """Load non-negated patterns from top-level .gitignore when explicit gitignore honoring is enabled."""
    gi = root_base / ".gitignore"
    if not gi.is_file() or gi.is_symlink():
        return []
    patterns: list[str] = []
    try:
        for raw_ln in gi.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#") or ln.startswith("!"):
                continue
            patterns.append(ln)
    except OSError:
        return []
    return patterns


def _matches_exclusion(rel_path: Path, pattern: str) -> bool:
    """Match glob or path prefix exclusions cleanly without false substring hits (M12)."""
    p = pattern.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    if not p:
        return False

    rel_posix = rel_path.as_posix()
    posix_obj = PurePosixPath(rel_posix)
    dir_parts = posix_obj.parts[:-1]

    if p.endswith("/**") or p.endswith("/*") or p.endswith("/"):
        prefix = p
        for suffix in ("/**", "/*", "/"):
            if prefix.endswith(suffix):
                prefix = prefix[: -len(suffix)]
        if not prefix:
            return False
        if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
            return True
        if "/" not in prefix and prefix in dir_parts:
            return True
        return False

    if any(ch in p for ch in "*?["):
        if posix_obj.match(p) or fnmatch.fnmatch(rel_posix, p):
            return True
        if "/**/" in p and fnmatch.fnmatch(rel_posix, p.replace("/**/", "/")):
            return True
        if "/" not in p and fnmatch.fnmatch(posix_obj.name, p):
            return True
        return False

    if rel_posix == p or rel_posix.startswith(p + "/"):
        return True
    if "/" not in p and p in dir_parts:
        return True
    return False


def _strip_comments_preserve_lines(source: str, language: str) -> str:
    """Compatibility wrapper returning stripped code without diagnostics."""
    stripped, _, _ = strip_comments_with_diagnostics(source, language)
    return stripped


def _mask_pem_lines_preserve_count(raw_lines: list[str]) -> list[str]:
    """Mask multiline PEM private key bodies line-by-line so partial snippets never leak key lines."""
    out: list[str] = []
    in_pem = False
    for ln in raw_lines:
        if re.search(r"-----BEGIN (?:[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----", ln):
            in_pem = True
            out.append("[REDACTED_PRIVATE_KEY_BLOCK]")
            if "-----END " in ln:
                in_pem = False
        elif in_pem:
            out.append("[REDACTED_PRIVATE_KEY_BLOCK]")
            if re.search(r"-----END (?:[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----", ln):
                in_pem = False
        else:
            out.append(ln)
    return out


def _extract_snippet(
    raw_lines: list[str],
    line_no: int,
    context: int = 1,
    *,
    end_line: int | None = None,
    mask_all_literals: bool = False,
    language: str | None = None,
) -> str:
    """Extract and deny-by-default mask 1-based line range snippet across flagged AND context lines (C1)."""
    safe_lines = _mask_pem_lines_preserve_count(raw_lines)
    idx = line_no - 1
    end_idx = (end_line - 1) if end_line and end_line >= line_no else idx
    start = max(0, idx - context)
    end = min(len(safe_lines), end_idx + context + 1)
    rendered: list[str] = []
    for ln in range(start, end):
        line_str = safe_lines[ln]
        if mask_all_literals and idx <= ln <= end_idx:
            line_str = redact_secret_line_literals(line_str)
        rendered.append(f"{ln + 1}: {line_str}")
    excerpt = "\n".join(rendered)
    return redact_context_snippet(mask_source_evidence(excerpt, language=language))


def _refine_inventory_facts(
    algo_name: str,
    purpose: str,
    mode: str | None,
    param_set: str | None,
    code_line: str,
) -> tuple[str, str | None, int | None, str | None, str | None]:
    """Derive exact algorithm, mode, key bits, digest, and elliptic curve from the matched construct (Issue 4)."""
    eff_algo = algo_name
    eff_mode = mode
    bits = int(param_set) if (param_set and param_set.isdigit()) else None
    digest_alg: str | None = None
    curve_name: str | None = None
    upper_line = code_line.upper()

    if algo_name == "3DES" and eff_mode is None:
        if any(tok in upper_line for tok in ("MODE_CBC", "MODES.CBC", "-CBC", "CBC")):
            eff_mode = "cbc"
        elif any(tok in upper_line for tok in ("MODE_ECB", "MODES.ECB", "-ECB", "ECB")):
            eff_mode = "ecb"

    elif algo_name == "HMAC":
        if re.search(r"(?i)\b(?:sha-?512|hmacsha512|hmac-sha512)\b", code_line):
            eff_algo = "HMAC-SHA512"
            digest_alg = "SHA-512"
        elif re.search(r"(?i)\b(?:sha-?384|hmacsha384|hmac-sha384)\b", code_line):
            eff_algo = "HMAC-SHA384"
            digest_alg = "SHA-384"
        elif re.search(r"(?i)\b(?:sha-?256|hmacsha256|hmac-sha256)\b", code_line):
            eff_algo = "HMAC-SHA256"
            digest_alg = "SHA-256"
        elif re.search(r"(?i)\b(?:sha-?1|hmacsha1|hmac-sha1)\b", code_line):
            eff_algo = "HMAC-SHA1"
            digest_alg = "SHA-1"
        elif re.search(r"(?i)\b(?:md5|hmacmd5|hmac-md5)\b", code_line):
            eff_algo = "HMAC-MD5"
            digest_alg = "MD5"

    elif algo_name in ("RSA", "DSA", "DH") and bits is None:
        m_bits = re.search(
            r"(?i)(?:key_size\s*=\s*|initialize\s*\(\s*|RSA\.(?:Create|generate)\s*\(\s*|RSACryptoServiceProvider\s*\(\s*|(?:generate_private_key|generate_parameters|GenerateKey)\s*\([^)\n]*?\b)(512|768|1024|2048|3072|4096)\b",
            code_line,
        )
        if m_bits:
            bits = int(m_bits.group(1))
        else:
            m_any = re.search(r"\b(512|768|1024|2048|3072|4096)\b", code_line)
            if m_any:
                bits = int(m_any.group(1))

    elif algo_name in ("ECDSA", "ECDH"):
        curve_map = (
            (r"(?i)\b(?:SECP192R1|prime192v1|P-?192)\b", "nist/P-192", 192),
            (r"(?i)\b(?:SECP224R1|P-?224)\b", "nist/P-224", 224),
            (r"(?i)\b(?:SECP256R1|prime256v1|P-?256)\b", "nist/P-256", 256),
            (r"(?i)\bSECP256K1\b", "secg/secp256k1", 256),
            (r"(?i)\b(?:SECP384R1|P-?384)\b", "nist/P-384", 384),
            (r"(?i)\b(?:SECP521R1|P-?521)\b", "nist/P-521", 521),
        )
        for c_pat, c_id, c_bits in curve_map:
            if re.search(c_pat, code_line):
                curve_name = c_id
                bits = c_bits
                break

    elif algo_name == "Ed25519":
        curve_name = "other/Ed25519"
    elif algo_name == "X25519":
        curve_name = "other/Curve25519"
    elif algo_name == "Ed448":
        curve_name = "other/Ed448"
    elif algo_name == "X448":
        curve_name = "other/Curve448"

    return eff_algo, eff_mode, bits, digest_alg, curve_name


def _collect_inventory_items(
    *,
    rel_path: str,
    language: str,
    raw_lines: list[str],
    code_lines: list[str],
    ast_lines: set[int],
    timestamp: str,
    start_idx: int,
    masked_lines_getter: Any | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str, int | None, str | None, str | None]] = set()
    for ln_idx, code_line in enumerate(code_lines):
        if not _INVENTORY_PREFILTER_RE.search(code_line):
            continue
        line_no = ln_idx + 1
        # Prevent raw hash patterns from duplicating an explicit HMAC-SHA1/SHA256/MD5 digest on the same call line
        line_has_hmac = bool(re.search(r"(?i)\b(?:hmac\.new|createHmac|hmac\.New)\b", code_line))
        for algo_name, purpose, lib_hint, mode, param_set, pat in _INVENTORY_PATTERNS:
            if line_has_hmac and purpose == "hashing":
                continue
            m = pat.search(code_line)
            if m:
                eff_algo, eff_mode, bits, digest_alg, curve_name = _refine_inventory_facts(
                    algo_name, purpose, mode, param_set, code_line
                )
                key = (rel_path, line_no, eff_algo, bits, eff_mode, curve_name)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                cls = classify_algorithm(eff_algo, key_size_bits=bits, mode=eff_mode, purpose=purpose)
                if cls.status == "recommended":
                    status = "compliant"
                elif cls.status in ("broken", "misconfigured_mode"):
                    status = "weak"
                elif cls.status == "deprecated" or (cls.status == "legacy" and cls.primitive_type == "mac"):
                    status = "deprecated"
                elif cls.quantum_vulnerable:
                    status = "quantum_vulnerable"
                else:
                    status = "needs_investigation"

                src_lines = masked_lines_getter() if masked_lines_getter is not None else raw_lines
                raw_snippet = src_lines[ln_idx].strip() if ln_idx < len(src_lines) else ""
                masked_raw = mask_source_evidence(raw_snippet, language=language)
                if re.search(
                    r"(?i)(?:password|passwd|secret|token|credential|api_?key|private_?key|hmac\.|createHmac|jwt\.|SecretKeySpec|SymmetricSecurityKey)",
                    masked_raw,
                ):
                    redacted_snippet = redact_secret_line_literals(masked_raw)
                else:
                    redacted_snippet, _ = redact_text(masked_raw)

                params: dict[str, Any] = {}
                if bits:
                    params["key_size_bits"] = bits
                elif param_set:
                    params["parameter_set"] = param_set
                if eff_mode:
                    params["mode"] = eff_mode
                if digest_alg:
                    params["hash_algorithm"] = digest_alg
                if curve_name:
                    params["curve"] = curve_name

                display_name = eff_algo
                if bits and str(bits) not in eff_algo and eff_algo in ("RSA", "DSA", "DH"):
                    display_name = f"{eff_algo}-{bits}"
                elif curve_name and eff_algo in ("ECDSA", "ECDH"):
                    display_name = f"{eff_algo} {curve_name.split('/')[-1]}"

                discovery_method = "cryptoguard-ast" if line_no in ast_lines else "cryptoguard-scanner"
                items.append(
                    {
                        "component_id": f"inv-{start_idx + len(items) + 1:04d}",
                        "component_name": f"{display_name} ({language})",
                        "algorithm": eff_algo,
                        "cryptographic_purpose": purpose,
                        "implementation_library": f"heuristic:{lib_hint}",
                        "library_version": "unspecified",
                        "programming_language": language,
                        "source_file": rel_path,
                        "location": {"line": line_no, "column": m.start() + 1, "symbol": ""},
                        "configuration": {
                            "classifier_status": cls.status,
                            "nist_quantum_category": cls.nist_quantum_category,
                            "detector_hint": lib_hint,
                        },
                        "parameters": params,
                        "associated_asset": rel_path,
                        "evidence": {
                            "snippet_redacted": redacted_snippet or "(matched in file)",
                            "matched_pattern": f"inventory.{eff_algo.lower()}",
                        },
                        "discovery_method": discovery_method,
                        "confidence": "high" if cls.status != "manual_review" else "medium",
                        "assessment_status": status,
                        "timestamp": timestamp,
                    }
                )
    return items


def _decode_source_bytes(raw_bytes: bytes) -> tuple[str, str | None]:
    """Decode raw source/config bytes handling UTF-16 BOM, BOM-less UTF-16, UTF-8, and binary detection (H3).

    Returns (decoded_text, warning_or_error_reason_or_None). Raises ValueError for genuine binary blobs.
    """
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw_bytes.decode("utf-16"), None
        except UnicodeDecodeError:
            return raw_bytes.decode("utf-16", errors="replace"), "Partial decode: malformed UTF-16 bytes decoded with U+FFFD replacement."
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        try:
            return raw_bytes.decode("utf-8-sig"), None
        except UnicodeDecodeError:
            return raw_bytes.decode("utf-8-sig", errors="replace"), "Partial decode: malformed UTF-8-BOM bytes decoded with U+FFFD replacement."

    sample = raw_bytes[:4096]
    if b"\x00" in sample:
        # Check heuristic BOM-less UTF-16LE / UTF-16BE when even length and alternating NUL pattern fits ASCII text
        if len(raw_bytes) >= 4 and len(raw_bytes) % 2 == 0:
            even_nuls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
            odd_nuls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
            half = max(1, len(sample) // 2)
            enc: str | None = None
            if odd_nuls / half > 0.30 and even_nuls / half < 0.05:
                enc = "utf-16-le"
            elif even_nuls / half > 0.30 and odd_nuls / half < 0.05:
                enc = "utf-16-be"
            if enc is not None:
                try:
                    decoded = raw_bytes.decode(enc)
                    sample_dec = decoded[:2048]
                    printable_ascii = sum(1 for c in sample_dec if c in "\r\n\t" or (32 <= ord(c) <= 126))
                    has_bad_ctrl = any(ord(c) < 32 and c not in "\r\n\t" for c in sample_dec)
                    if sample_dec and (not has_bad_ctrl) and (printable_ascii / len(sample_dec)) >= 0.70:
                        return decoded, None
                except UnicodeDecodeError:
                    pass
        raise ValueError("binary NUL bytes detected")

    try:
        return raw_bytes.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw_bytes.decode("utf-8", errors="replace"), "Partial decode: non-UTF-8 bytes decoded with U+FFFD replacement."


_INLINE_SUPPRESSION_RE = re.compile(
    r"cryptoguard:ignore\[([^\]]+)\](.*)$",
    re.IGNORECASE,
)


def _is_inside_string_literal(line: str, pos: int) -> bool:
    """Return True if character index `pos` sits inside a single/double/backtick string literal on `line`."""
    in_sq = in_dq = in_bt = esc = False
    i = 0
    limit = min(pos, len(line))
    while i < limit:
        ch = line[i]
        if esc:
            esc = False
            i += 1
            continue
        if ch == "\\" and (in_sq or in_dq or in_bt):
            esc = True
            i += 1
            continue
        if ch == "'" and not in_dq and not in_bt:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and not in_bt:
            in_dq = not in_dq
        elif ch == "`" and not in_sq and not in_dq:
            in_bt = not in_bt
        i += 1
    return in_sq or in_dq or in_bt


def _parse_inline_suppressions(
    raw_lines: list[str],
    rel_path: str,
    *,
    reference_date: _dt.date | None = None,
) -> tuple[dict[tuple[int, str], dict[str, str]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse reasoned inline suppressions (`# cryptoguard:ignore[rule-id] -- Reason: ...; expires=YYYY-MM-DD`).

    Generic `# nosec` / `# noqa` comments are ignored. Missing reason, wildcards,
    or missing/expired dates do NOT suppress findings and are returned separately.
    """
    today = reference_date or _dt.datetime.now(tz=_dt.timezone.utc).date()
    valid_map: dict[tuple[int, str], dict[str, str]] = {}
    expired_list: list[dict[str, Any]] = []
    invalid_list: list[dict[str, Any]] = []

    for idx, line_str in enumerate(raw_lines):
        # Inspect only comment tails (line comment or standalone comment)
        comment_pos = -1
        in_sq = in_dq = in_bt = esc = False
        for ci, ch in enumerate(line_str):
            if esc:
                esc = False
                continue
            if ch == "\\" and (in_sq or in_dq or in_bt):
                esc = True
                continue
            if ch == "'" and not in_dq and not in_bt:
                in_sq = not in_sq
            elif ch == '"' and not in_sq and not in_bt:
                in_dq = not in_dq
            elif ch == "`" and not in_sq and not in_dq:
                in_bt = not in_bt
            elif not in_sq and not in_dq and not in_bt:
                if ch == "#" or (ch == "/" and ci + 1 < len(line_str) and line_str[ci + 1] in ("/", "*")):
                    comment_pos = ci
                    break
        if comment_pos == -1:
            continue

        comment_text = line_str[comment_pos:]
        m = _INLINE_SUPPRESSION_RE.search(comment_text)
        if not m:
            continue

        raw_rule_list = m.group(1).strip()
        tail = m.group(2).strip().rstrip("*/").strip()
        line_no = idx + 1
        # Preceding comment line (`# ...`) applies to next line `line_no + 1`; inline comment applies to `line_no`
        is_standalone = not line_str[:comment_pos].strip()
        target_line = (line_no + 1) if is_standalone else line_no

        rule_ids = [r.strip() for r in raw_rule_list.split(",") if r.strip()]
        if not rule_ids or any("*" in r or "?" in r for r in rule_ids):
            invalid_list.append(
                {"file": rel_path, "line": line_no, "rule_id": raw_rule_list, "reason": "Empty or wildcard rule ID is not permitted."}
            )
            continue

        reason_m = re.search(r"--\s*Reason\s*:\s*([^;\r\n]+)", tail, re.IGNORECASE)
        exp_m = re.search(r"\bexpires\s*=\s*(\d{4}-\d{2}-\d{2})\b", tail, re.IGNORECASE)
        reason_text = reason_m.group(1).strip() if reason_m else ""
        if len(reason_text) < 5:
            invalid_list.append(
                {"file": rel_path, "line": line_no, "rule_id": ",".join(rule_ids), "reason": "Inline suppression missing required `-- Reason: <explanation>`."}
            )
            continue
        if not exp_m:
            invalid_list.append(
                {"file": rel_path, "line": line_no, "rule_id": ",".join(rule_ids), "reason": "Inline suppression missing required `expires=YYYY-MM-DD`."}
            )
            continue
        try:
            exp_date = _dt.date.fromisoformat(exp_m.group(1))
        except ValueError:
            invalid_list.append(
                {"file": rel_path, "line": line_no, "rule_id": ",".join(rule_ids), "reason": f"Invalid expiration date {exp_m.group(1)!r}."}
            )
            continue

        if exp_date < today:
            expired_list.append(
                {
                    "file": rel_path,
                    "line": line_no,
                    "target_line": target_line,
                    "rule_id": ",".join(rule_ids),
                    "reason": reason_text,
                    "expires": exp_m.group(1),
                }
            )
            continue

        for rid in rule_ids:
            valid_map[(target_line, rid)] = {
                "rule_id": rid,
                "reason": reason_text,
                "expires": exp_m.group(1),
                "suppression_line": str(line_no),
            }

    return valid_map, expired_list, invalid_list


def finding_fingerprint(finding: dict[str, Any]) -> str:
    """Compute stable baseline fingerprint from the finding's own target line (not neighboring context)."""
    raw_ev = str(finding.get("evidence", ""))
    target_line = int(finding.get("line", 0) or 0)
    picked_lines: list[str] = []
    if target_line >= 1:
        prefix = f"{target_line}:"
        for ln in raw_ev.splitlines():
            if ln.lstrip().startswith(prefix):
                picked_lines.append(re.sub(r"^\d+:\s*", "", ln.lstrip()))
    if not picked_lines:
        picked_lines = [re.sub(r"^\d+:\s*", "", ln) for ln in raw_ev.splitlines()]
    norm_ev = re.sub(r"\s+", " ", " ".join(picked_lines)).strip()
    payload = "|".join(
        [
            str(finding.get("rule_id", "")),
            str(finding.get("file", "")),
            str(finding.get("detected_implementation", "")),
            norm_ev,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def build_baseline(scan_result: dict[str, Any], *, timestamp: str | None = None) -> dict[str, Any]:
    """Build a baseline JSON manifest of existing finding fingerprints."""
    counts: dict[str, int] = {}
    entries: list[dict[str, Any]] = []
    for f in scan_result.get("findings", []):
        fp = finding_fingerprint(f)
        occ = counts.get(fp, 0) + 1
        counts[fp] = occ
        entries.append(
            {
                "fingerprint": fp,
                "occurrence": occ,
                "rule_id": f.get("rule_id", ""),
                "file": f.get("file", ""),
                "severity": f.get("severity", ""),
            }
        )
    return {
        "schema_version": "1.0.0",
        "generated_at": timestamp or utc_now_iso(),
        "entries": entries,
    }


def apply_baseline(
    findings: list[dict[str, Any]],
    baseline_doc: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split findings into (new_or_unbaselined_findings, baseline_suppressed_findings)."""
    allowed_keys: set[tuple[str, int]] = set()
    for ent in baseline_doc.get("entries", []):
        if isinstance(ent, dict) and ent.get("fingerprint"):
            allowed_keys.add((str(ent["fingerprint"]), int(ent.get("occurrence", 1))))

    occ_seen: dict[str, int] = {}
    active: list[dict[str, Any]] = []
    baselined: list[dict[str, Any]] = []
    for f in findings:
        fp = finding_fingerprint(f)
        occ = occ_seen.get(fp, 0) + 1
        occ_seen[fp] = occ
        if (fp, occ) in allowed_keys:
            baselined.append({**f, "baseline_fingerprint": fp})
        else:
            active.append(f)
    return active, baselined


class _SpanDeduplicator:
    """Deterministic source-occurrence deduplicator across line and statement passes."""

    def __init__(self) -> None:
        self.seen_line_hits: dict[tuple[str, str, int], list[tuple[int, int, str]]] = {}
        self.seen_stmt_hits: dict[tuple[str, str], list[tuple[int, int, int, int, int, int, str]]] = {}

    def is_duplicate(
        self,
        rule_id: str,
        rel_file: str,
        s_ln: int,
        e_ln: int,
        col_start: int,
        col_end: int,
        syntax_mode: str,
        *,
        matched_norm: str = "",
        st_start_col: int = 0,
        st_end_col: int = 0,
        stmt_key: tuple[Any, ...] | None = None,
        consumed_for_stmt: set[tuple[str, int]] | None = None,
    ) -> bool:
        del stmt_key
        if syntax_mode == "line":
            spans = self.seen_line_hits.setdefault((rule_id, rel_file, s_ln), [])
            for prev_cs, prev_ce, _ in spans:
                if not (col_end <= prev_cs or col_start >= prev_ce):
                    return True
            spans.append((col_start, col_end, matched_norm))
            return False

        stmt_hits = self.seen_stmt_hits.setdefault((rule_id, rel_file), [])
        for prev_s, prev_e, prev_sc, prev_ec, prev_ms, prev_me, _ in stmt_hits:
            if prev_s == s_ln and prev_e == e_ln and prev_sc == st_start_col and prev_ec == st_end_col:
                if not (col_end <= prev_ms or col_start >= prev_me):
                    return True

        used = consumed_for_stmt if consumed_for_stmt is not None else set()
        for ln_check in range(s_ln, e_ln + 1):
            for l_idx, (_, _, prev_norm) in enumerate(self.seen_line_hits.get((rule_id, rel_file, ln_check), [])):
                tok = ("line", (ln_check << 20) + l_idx)
                if tok in used:
                    continue
                if prev_norm == matched_norm or (
                    prev_norm and matched_norm and (prev_norm in matched_norm or matched_norm in prev_norm)
                ):
                    used.add(tok)
                    return True

        cur_width = (e_ln - s_ln, (st_end_col - st_start_col) if e_ln == s_ln else 10**6)
        for s_idx, (prev_s, prev_e, prev_sc, prev_ec, _, _, prev_norm) in enumerate(stmt_hits):
            if prev_s == s_ln and prev_e == e_ln and prev_sc == st_start_col and prev_ec == st_end_col:
                continue
            if prev_s >= s_ln and prev_e <= e_ln:
                prev_width = (prev_e - prev_s, (prev_ec - prev_sc) if prev_e == prev_s else 10**6)
                is_strictly_inner = prev_width < cur_width and (
                    e_ln > s_ln or (prev_sc >= st_start_col and prev_ec <= st_end_col)
                )
                if not is_strictly_inner:
                    continue
                tok = ("stmt", s_idx)
                if tok in used:
                    continue
                if prev_norm == matched_norm or (
                    prev_norm and matched_norm and (prev_norm in matched_norm or matched_norm in prev_norm)
                ):
                    used.add(tok)
                    return True

        stmt_hits.append((s_ln, e_ln, st_start_col, st_end_col, col_start, col_end, matched_norm))
        return False


def _discover_candidate_files(
    target_path: Path,
    root_base: Path,
    installed_skill_dirs: list[Path],
    exclusion_list: list[str],
    gitignore_patterns: list[str],
    skipped_files_breakdown: dict[str, int],
    excluded_paths: list[dict[str, str]],
    inaccessible_files: list[dict[str, str]],
    parser_warnings: list[dict[str, str]],
    errors: list[str],
) -> tuple[list[Path], int, int]:
    """Walk target_path safely with symlink, skill-root, scope, and .gitignore pruning."""
    if target_path.is_file():
        return [target_path], 1, 0

    candidate_files: list[Path] = []
    files_discovered = 0
    files_skipped = 0
    truncated_walk = False

    for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
        cur_dir = Path(dirpath)
        pruned_dirs: list[str] = []
        for dname in sorted(dirnames):
            dpath = cur_dir / dname
            if dpath.is_symlink():
                try:
                    dpath.resolve().relative_to(root_base)
                except (OSError, ValueError):
                    skipped_files_breakdown["external_or_broken_symlinks"] += 1
                    files_skipped += 1
                    files_discovered += 1
                    inaccessible_files.append({"file": dname, "reason": "External or broken symlinked directory skipped."})
                    errors.append(f"Skipped external/broken symlinked directory: {dname}")
                continue
            if dname in _DEFAULT_SKIP_DIRS:
                skipped_files_breakdown["excluded_dirs"] += 1
                try:
                    rel_d = dpath.relative_to(target_path).as_posix()
                except ValueError:
                    rel_d = dname
                excluded_paths.append({"path": rel_d, "reason": "default VCS/environment/cache directory"})
                continue
            try:
                d_res = dpath.resolve()
            except OSError as exc:
                inaccessible_files.append({"file": dname, "reason": f"Directory resolution failed ({safe_exception_message(exc)})"})
                errors.append(f"Directory resolution failed for {dname}: {safe_exception_message(exc)}")
                continue
            if installed_skill_dirs and any(d_res == sd or sd in d_res.parents for sd in installed_skill_dirs):
                skill_file_count = sum(len(fs) for _, _, fs in os.walk(dpath, followlinks=False))
                skipped_files_breakdown["excluded_skill_dirs"] += skill_file_count
                files_skipped += skill_file_count
                files_discovered += skill_file_count
                continue
            try:
                rel_dir_path = d_res.relative_to(root_base)
            except ValueError:
                inaccessible_files.append({"file": dname, "reason": "Directory resolved outside scan root."})
                errors.append(f"Skipped directory resolving outside scan root: {dname}")
                continue
            if any(_matches_exclusion(rel_dir_path, ex) for ex in exclusion_list):
                dir_file_count = sum(len(fs) for _, _, fs in os.walk(dpath, followlinks=False))
                skipped_files_breakdown["excluded_by_scope"] += dir_file_count
                files_skipped += dir_file_count
                files_discovered += dir_file_count
                excluded_paths.append({"path": rel_dir_path.as_posix(), "reason": "explicitly excluded by scope/CLI"})
                continue
            if gitignore_patterns and any(_matches_exclusion(rel_dir_path, gp) for gp in gitignore_patterns):
                dir_file_count = sum(len(fs) for _, _, fs in os.walk(dpath, followlinks=False))
                skipped_files_breakdown["excluded_by_gitignore"] += dir_file_count
                files_skipped += dir_file_count
                files_discovered += dir_file_count
                excluded_paths.append({"path": rel_dir_path.as_posix(), "reason": "excluded by .gitignore"})
                continue
            pruned_dirs.append(dname)
        dirnames[:] = pruned_dirs

        for fname in sorted(filenames):
            if files_discovered >= _MAX_WALK_ENTRIES:
                truncated_walk = True
                break
            candidate_files.append(cur_dir / fname)
            files_discovered += 1
        if truncated_walk:
            break

    if truncated_walk:
        msg = f"Traversal entry cap ({_MAX_WALK_ENTRIES}) reached; partial repository coverage."
        parser_warnings.append({"file": ".", "reason": msg})
        errors.append(msg)
    return candidate_files, files_discovered, files_skipped


def _read_candidate_file(
    fpath: Path,
    target_path: Path,
    root_base: Path,
    installed_skill_dirs: list[Path],
    exclusion_list: list[str],
    gitignore_patterns: list[str],
    skipped_files_breakdown: dict[str, int],
    excluded_paths: list[dict[str, str]],
    inaccessible_files: list[dict[str, str]],
    partially_decoded_files: list[dict[str, str]],
    parser_warnings: list[dict[str, str]],
    unsupported_files: list[str],
    errors: list[str],
) -> tuple[str, tuple[str, str, Path, list[str], list[str], str] | None]:
    """Validate path safety, language support, size bounds, and decode text for one candidate file."""
    if fpath.is_symlink():
        try:
            fpath_res = fpath.resolve(strict=True)
            fpath_res.relative_to(root_base)
        except (OSError, ValueError) as exc:
            rel_sym = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path)).replace("\\", "/")
            skipped_files_breakdown["external_or_broken_symlinks"] += 1
            reason = f"External or broken symlink skipped ({safe_exception_message(exc)})"
            inaccessible_files.append({"file": rel_sym, "reason": reason})
            errors.append(f"Skipped symlink {rel_sym}: {reason}")
            return "skipped", None
    else:
        try:
            fpath_res = fpath.resolve()
            if target_path.is_dir():
                fpath_res.relative_to(root_base)
        except (OSError, ValueError) as exc:
            inaccessible_files.append({"file": fpath.name, "reason": safe_exception_message(exc)})
            errors.append(f"Inaccessible file {fpath.name}: {safe_exception_message(exc)}")
            return "inaccessible", None

    rel_path = Path(fpath.name) if target_path.is_file() else fpath_res.relative_to(root_base)
    rel = rel_path.as_posix()
    if installed_skill_dirs and any(fpath_res == sd or sd in fpath_res.parents for sd in installed_skill_dirs):
        skipped_files_breakdown["excluded_skill_dirs"] += 1
        return "skipped", None
    if any(part in _DEFAULT_SKIP_DIRS for part in rel_path.parts[:-1]):
        skipped_files_breakdown["excluded_dirs"] += 1
        return "skipped", None
    if any(_matches_exclusion(rel_path, ex) for ex in exclusion_list):
        skipped_files_breakdown["excluded_by_scope"] += 1
        excluded_paths.append({"path": rel, "reason": "explicitly excluded by scope/CLI"})
        return "skipped", None
    if gitignore_patterns and any(_matches_exclusion(rel_path, gp) for gp in gitignore_patterns):
        skipped_files_breakdown["excluded_by_gitignore"] += 1
        excluded_paths.append({"path": rel, "reason": "excluded by .gitignore"})
        return "skipped", None

    lang = _detect_language(fpath)
    if lang is None:
        fname_low = fpath.name.lower()
        suf_low = fpath.suffix.lower()
        if fname_low in _LOCKFILE_NAMES or fname_low.endswith(".lock"):
            skipped_files_breakdown["lockfiles"] += 1
            unsupported_files.append(f"{rel} (lockfile)")
        elif suf_low in _DOC_ASSET_SUFFIXES or fname_low == ".env.example":
            skipped_files_breakdown["non_code_assets"] += 1
        else:
            skipped_files_breakdown["unsupported_extensions"] += 1
            unsupported_files.append(rel)
        return "skipped", None

    try:
        file_size = fpath_res.stat().st_size
    except (PermissionError, OSError) as exc:
        msg = safe_exception_message(exc)
        inaccessible_files.append({"file": rel, "reason": msg})
        errors.append(f"Inaccessible file {rel}: {msg}")
        return "inaccessible", None

    if file_size > _MAX_SCAN_FILE_BYTES:
        skipped_files_breakdown["binary_or_oversized"] += 1
        unsupported_files.append(f"{rel} (binary or >{_MAX_SCAN_FILE_BYTES // 1_000_000}MB limit)")
        return "skipped", None

    try:
        with fpath_res.open("rb") as fh:
            raw_bytes = fh.read(_MAX_SCAN_FILE_BYTES + 1)
    except (PermissionError, OSError) as exc:
        msg = safe_exception_message(exc)
        inaccessible_files.append({"file": rel, "reason": msg})
        errors.append(f"Inaccessible file {rel}: {msg}")
        return "inaccessible", None

    if len(raw_bytes) > _MAX_SCAN_FILE_BYTES:
        skipped_files_breakdown["binary_or_oversized"] += 1
        unsupported_files.append(f"{rel} (binary or >{_MAX_SCAN_FILE_BYTES // 1_000_000}MB limit)")
        return "skipped", None

    try:
        raw_text, decode_warn = _decode_source_bytes(raw_bytes)
    except ValueError:
        skipped_files_breakdown["binary_or_oversized"] += 1
        unsupported_files.append(f"{rel} (binary or >{_MAX_SCAN_FILE_BYTES // 1_000_000}MB limit)")
        return "skipped", None

    if decode_warn:
        warn_msg = f"Partial decode in {rel}: {decode_warn}"
        partially_decoded_files.append({"file": rel, "reason": warn_msg})
        errors.append(warn_msg)

    raw_lines = raw_text.splitlines()
    long_lines_truncated = 0
    bounded_raw_lines: list[str] = []
    for ln_str in raw_lines:
        if len(ln_str) > _MAX_SCAN_LINE_CHARS:
            long_lines_truncated += 1
            bounded_raw_lines.append(ln_str[:_MAX_SCAN_LINE_CHARS])
        else:
            bounded_raw_lines.append(ln_str)
    if long_lines_truncated > 0:
        trunc_msg = (
            f"Parser warning in {rel}: {long_lines_truncated} line(s) exceeded "
            f"{_MAX_SCAN_LINE_CHARS}-char ReDoS safety bound and were prefix-truncated."
        )
        parser_warnings.append({"file": rel, "reason": trunc_msg})
        errors.append(trunc_msg)
    bounded_text = "\n".join(bounded_raw_lines)
    return "ok", (rel, lang, rel_path, raw_lines, bounded_raw_lines, bounded_text)


def _scan_single_file(
    *,
    fpath_name: str,
    rel: str,
    lang: str,
    rel_path: Path,
    raw_lines: list[str],
    bounded_raw_lines: list[str],
    bounded_text: str,
    active_rules: tuple[RuleSpec, ...],
    dedup: _SpanDeduplicator,
    ts: str,
    suppression_reference_date: _dt.date | None,
    rules_executed_ids: set[str],
    inventory_components: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    suppressed_findings: list[dict[str, Any]],
    expired_suppressions: list[dict[str, Any]],
    invalid_suppressions: list[dict[str, Any]],
    parser_warnings: list[dict[str, str]],
    errors: list[str],
) -> None:
    """Analyze a single decoded source file for inventory items and security findings."""
    stripped_text, prep_warnings, _ = strip_comments_with_diagnostics(bounded_text, lang)
    code_lines = stripped_text.splitlines()
    while len(code_lines) < len(raw_lines):
        code_lines.append("")

    _masked_lines_cache: list[str] | None = None

    def _get_masked_raw_lines() -> list[str]:
        nonlocal _masked_lines_cache
        if _masked_lines_cache is None:
            masked_full = mask_source_evidence(
                "\n".join(_mask_pem_lines_preserve_count(bounded_raw_lines)),
                language=lang,
            )
            lines_out = masked_full.splitlines()
            while len(lines_out) < len(raw_lines):
                lines_out.append("")
            _masked_lines_cache = lines_out
        return _masked_lines_cache

    logical_stmts, stmt_warnings, _ = extract_logical_statements_with_diagnostics(bounded_text, code_lines, lang)
    seen_warn_msgs: set[str] = set()
    for pw in list(prep_warnings) + list(stmt_warnings):
        if pw in seen_warn_msgs:
            continue
        seen_warn_msgs.add(pw)
        msg = f"Parser warning in {rel}: {pw}"
        parser_warnings.append({"file": rel, "reason": msg})
        errors.append(msg)

    ast_lines: set[int] = set()
    if lang not in ("json", "key"):
        inv_lines = list(code_lines)
        for st in logical_stmts:
            if st.start_line - 1 < len(inv_lines):
                inv_lines[st.start_line - 1] = f"{inv_lines[st.start_line - 1]} ; {st.normalized_text}"
                if st.via_alias or lang == "python":
                    ast_lines.add(st.start_line)
        inventory_components.extend(
            _collect_inventory_items(
                rel_path=rel,
                language=lang,
                raw_lines=raw_lines,
                code_lines=inv_lines,
                ast_lines=ast_lines,
                timestamp=ts,
                start_idx=len(inventory_components),
                masked_lines_getter=_get_masked_raw_lines,
            )
        )

    is_localization_json = lang == "json" and (
        any(part.lower() in ("locales", "locale", "i18n", "translations") for part in rel_path.parts[:-1])
        or ".i18n." in fpath_name.lower()
    )
    file_suppressions, file_expired_sups, file_invalid_sups = _parse_inline_suppressions(
        bounded_raw_lines,
        rel,
        reference_date=suppression_reference_date,
    )
    expired_suppressions.extend(file_expired_sups)
    invalid_suppressions.extend(file_invalid_sups)
    is_code_language = lang not in ("env", "yaml", "config", "dockerfile", "json", "toml", "terraform", "xml", "gradle", "key")
    cross_rule_seen_ecb: set[tuple[str, int]] = set()
    file_findings_start = len(findings)

    for rule in active_rules:
        if lang == "json":
            if "json" not in rule.languages and rule.category != "secret":
                continue
            if is_localization_json and rule.rule_id == "cses.secret.json-hardcoded-credential":
                continue
        elif "*" not in rule.languages and lang not in rule.languages:
            continue
        rules_executed_ids.add(rule.rule_id)
        search_lines = bounded_raw_lines if rule.scan_comments else code_lines

        def _record_rule_match(
            *,
            s_ln: int,
            e_ln: int,
            matched_text: str,
            context_lines: list[str],
            ctx_idx: int,
            match_obj: re.Match[str],
            syntax_mode: str,
            st_start_col: int = 0,
            st_end_col: int = 0,
            consumed_for_stmt: set[tuple[str, int]] | None = None,
            confidence_override: str | None = None,
        ) -> None:
            eff_sev = rule.severity
            eff_ver = rule.verification_status
            eff_cls = rule.classification
            if confidence_override == "needs_investigation":
                eff_sev = "needs_investigation"
                eff_ver = "needs_investigation"
                eff_cls = "suspected_pattern"
            if rule.context_validator is not None:
                keep, override = rule.context_validator(matched_text, context_lines, ctx_idx, match_obj)
                if not keep:
                    return
                if override == "needs_investigation" or confidence_override == "needs_investigation":
                    eff_sev = "needs_investigation"
                    eff_ver = "needs_investigation"
                    eff_cls = "suspected_pattern"
                elif override == "high_review":
                    eff_sev = "high"
                    eff_ver = "needs_investigation"
                    eff_cls = "misconfiguration"
                elif override == "high" and rule.category in ("hash", "prng", "jwt"):
                    eff_sev = "high"
                    eff_ver = "verified"
                    eff_cls = "misconfiguration" if rule.category == "jwt" else "verified_vulnerability"

            if rule.rule_id in ("cses.java.aes-ecb-mode", "cses.java.aes-ecb-string-var"):
                ecb_key = (rel, s_ln)
                if ecb_key in cross_rule_seen_ecb:
                    for prev_f in findings[file_findings_start:]:
                        if prev_f["line"] == s_ln and prev_f["rule_id"] in ("cses.java.aes-ecb-mode", "cses.java.aes-ecb-string-var"):
                            prev_f.setdefault("also_matched_rules", [])
                            if rule.rule_id not in prev_f["also_matched_rules"] and rule.rule_id != prev_f["rule_id"]:
                                prev_f["also_matched_rules"].append(rule.rule_id)
                    return
                cross_rule_seen_ecb.add(ecb_key)

            matched_norm = " ".join(match_obj.group(0).split())
            if dedup.is_duplicate(
                rule.rule_id,
                rel,
                s_ln,
                e_ln,
                match_obj.start(),
                match_obj.end(),
                syntax_mode,
                matched_norm=matched_norm,
                st_start_col=st_start_col,
                st_end_col=st_end_col,
                consumed_for_stmt=consumed_for_stmt,
            ):
                return

            is_secret_rule = rule.category == "secret" or rule.rule_id in (
                "cses.jwt.weak-hmac-secret-literal",
                "cses.crypto.short-literal-hmac-key",
            )
            snippet = _extract_snippet(
                _get_masked_raw_lines(),
                s_ln,
                end_line=e_ln,
                context=1,
                mask_all_literals=is_secret_rule,
                language=lang,
            )
            cls_info = classify_algorithm(rule.algorithm)
            safer_redacted, _ = redact_text(rule.safer_example)

            sup_meta = file_suppressions.get((s_ln, rule.rule_id))
            entry_dict = {
                "finding_id": f"CG-{len(findings) + 1:04d}",
                "title": rule.title,
                "classification": eff_cls,
                "verification_status": eff_ver,
                "file": rel,
                "line": s_ln,
                "symbol": "",
                "detected_implementation": f"{lang}: {rule.algorithm}",
                "algorithm": rule.algorithm,
                "why_it_matters": rule.why_it_matters,
                "evidence": snippet,
                "severity": eff_sev,
                "business_priority": _PRIORITY_FOR_SEV.get(eff_sev, "p2_planned"),
                "quantum_exposure": cls_info.quantum_exposure,
                "confidence": rule.confidence,
                "remediation_complexity": "low" if rule.category in ("secret", "tls_client", "iv_nonce") else "medium",
                "assessment_rationale": (
                    f"Matched rule {rule.rule_id} in {rel} at lines {s_ln}-{e_ln} ({lang}, {syntax_mode})."
                    if e_ln > s_ln
                    else f"Matched rule {rule.rule_id} in {rel} at line {s_ln} ({lang}, {syntax_mode})."
                ),
                "cwe_ids": list(rule.cwe_ids),
                "standards_references": list(rule.standards_references),
                "recommended_fix": rule.recommended_fix,
                "safer_example": safer_redacted,
                "verification_method": rule.verification_method,
                "source_tool": "cryptoguard-scanner",
                "rule_id": rule.rule_id,
                "timestamp": ts,
            }
            if sup_meta is not None:
                suppressed_findings.append({**entry_dict, "suppression": sup_meta})
            else:
                findings.append(entry_dict)

        skip_str_interior = is_code_language and rule.category != "secret" and rule.rule_id != "cses.java.aes-ecb-string-var"
        for idx, line_text in enumerate(search_lines):
            for match in rule.pattern.finditer(line_text):
                if skip_str_interior and _is_inside_string_literal(line_text, match.start()):
                    continue
                _record_rule_match(
                    s_ln=idx + 1,
                    e_ln=idx + 1,
                    matched_text=line_text,
                    context_lines=search_lines,
                    ctx_idx=idx,
                    match_obj=match,
                    syntax_mode="line",
                )

        if not rule.scan_comments:
            for st in logical_stmts:
                mode_tag = "ast-alias" if st.via_alias else "multiline-statement"
                stmt_consumed: set[tuple[str, int]] = set()
                for match in rule.pattern.finditer(st.normalized_text):
                    _record_rule_match(
                        s_ln=st.start_line,
                        e_ln=st.end_line,
                        matched_text=st.normalized_text,
                        context_lines=[st.normalized_text],
                        ctx_idx=0,
                        match_obj=match,
                        syntax_mode=mode_tag,
                        st_start_col=st.start_col,
                        st_end_col=st.end_col,
                        consumed_for_stmt=stmt_consumed,
                        confidence_override=getattr(st, "confidence_override", None),
                    )


def _finalize_scan_summary(
    *,
    assessment_id: str,
    ts: str,
    active_rules: tuple[RuleSpec, ...],
    rules_executed_ids: set[str],
    files_discovered: int,
    files_scanned: int,
    files_skipped: int,
    skipped_files_breakdown: dict[str, int],
    excluded_paths: list[dict[str, str]],
    excluded_skill_rel_dirs: list[str],
    languages_seen: set[str],
    inaccessible_files: list[dict[str, str]],
    partially_decoded_files: list[dict[str, str]],
    parser_warnings: list[dict[str, str]],
    unsupported_files: list[str],
    findings: list[dict[str, Any]],
    suppressed_findings: list[dict[str, Any]],
    expired_suppressions: list[dict[str, Any]],
    invalid_suppressions: list[dict[str, Any]],
    baseline: dict[str, Any] | None,
    inventory_components: list[dict[str, Any]],
    errors: list[str],
) -> dict[str, Any]:
    """Apply baseline, determine honest scan_status and coverage limitations, and assemble scan report."""
    baseline_suppressed_findings: list[dict[str, Any]] = []
    if baseline is not None:
        findings, baseline_suppressed_findings = apply_baseline(findings, baseline)

    for f_idx, f_item in enumerate(findings, start=1):
        f_item["finding_id"] = f"CG-{f_idx:04d}"

    rules_skipped = [
        {"rule_id": r.rule_id, "reason": f"No files matched target languages ({', '.join(r.languages)})"}
        for r in active_rules
        if r.rule_id not in rules_executed_ids
    ]

    has_coverage_gaps = bool(
        inaccessible_files
        or partially_decoded_files
        or parser_warnings
        or skipped_files_breakdown["unsupported_extensions"] > 0
        or skipped_files_breakdown["binary_or_oversized"] > 0
        or skipped_files_breakdown["excluded_by_gitignore"] > 0
    )
    if files_scanned == 0 and inaccessible_files:
        scan_status = "inaccessible_files"
    elif files_scanned == 0:
        scan_status = "nothing_scanned"
    elif has_coverage_gaps:
        scan_status = "partial"
    elif findings:
        scan_status = "completed_with_findings"
    else:
        scan_status = "completed_clean"

    limitations: list[str] = []
    if files_scanned == 0 and not inaccessible_files:
        if files_discovered == 0:
            msg = "Target directory is empty; 0 files discovered."
        elif unsupported_files:
            msg = f"No supported files scanned; only unsupported files found ({len(unsupported_files)})."
        else:
            msg = f"No files scanned; all {files_skipped} discovered file(s) were skipped or excluded."
        limitations.append(msg)
        errors.append(msg)
    if excluded_skill_rel_dirs:
        limitations.append(f"Excluded nested CryptoGuard skill installation directory: {', '.join(excluded_skill_rel_dirs)}")
    if unsupported_files:
        limitations.append(f"Unsupported or skipped lock/non-code/binary files: {', '.join(unsupported_files[:10])}")
    if inaccessible_files:
        limitations.append(f"{len(inaccessible_files)} file(s) could not be read due to permissions, external symlinks, or OS errors.")
    if partially_decoded_files:
        limitations.append(f"{len(partially_decoded_files)} file(s) contained non-UTF-8 bytes and were scanned with replacement decoding.")
    if parser_warnings:
        limitations.append(f"{len(parser_warnings)} file(s) had comment-preprocessing or parser warnings.")
    limitations.append("Static repository scan only; live TLS endpoints require separate authorized tls-check.")

    return {
        "assessment_id": assessment_id,
        "generated_at": ts,
        "scan_status": scan_status,
        "files_discovered": files_discovered,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "skipped_files_breakdown": skipped_files_breakdown,
        "excluded_paths": excluded_paths,
        "excluded_skill_dirs": excluded_skill_rel_dirs,
        "languages_detected": sorted(languages_seen),
        "inaccessible_files": inaccessible_files,
        "partially_decoded_files": partially_decoded_files,
        "parser_warnings": parser_warnings,
        "unsupported_files": unsupported_files,
        "rules_executed": sorted(rules_executed_ids),
        "rules_skipped": rules_skipped,
        "findings": findings,
        "suppressed_findings": suppressed_findings,
        "expired_suppressions": expired_suppressions,
        "invalid_suppressions": invalid_suppressions,
        "baseline_suppressed_findings": baseline_suppressed_findings,
        "baseline_suppressed_count": len(baseline_suppressed_findings),
        "inventory": {
            "schema_version": "1.0.0",
            "generated_at": ts,
            "assessment_id": assessment_id,
            "coverage_limitations": limitations,
            "components": inventory_components,
        },
        "errors": errors,
    }


def scan_target(
    target_path: Path,
    *,
    assessment_id: str = "cryptoguard-scan",
    exclusions: list[str] | None = None,
    rules: tuple[RuleSpec, ...] | None = None,
    timestamp: str | None = None,
    respect_gitignore: bool = False,
    baseline: dict[str, Any] | None = None,
    suppression_reference_date: _dt.date | None = None,
) -> dict[str, Any]:
    """Scan a file or directory using modular rules and collect evidence + inventory."""
    ts = timestamp or utc_now_iso()
    active_rules = rules or build_rule_registry()
    exclusion_list = exclusions or []

    if not target_path.exists():
        return {
            "assessment_id": assessment_id,
            "generated_at": ts,
            "scan_status": "failed",
            "files_scanned": 0,
            "files_skipped": 0,
            "inaccessible_files": [],
            "unsupported_files": [],
            "rules_executed": [],
            "rules_skipped": [],
            "findings": [],
            "inventory": {
                "schema_version": "1.0.0",
                "generated_at": ts,
                "assessment_id": assessment_id,
                "coverage_limitations": [f"Target path does not exist: {target_path}"],
                "components": [],
            },
            "errors": [f"Target path not found: {target_path}"],
        }

    root_base = (target_path if target_path.is_dir() else target_path.parent).resolve()
    installed_skill_dirs = _discover_installed_skill_dirs(root_base) if target_path.is_dir() else []
    gitignore_patterns = _load_gitignore_patterns(root_base) if (respect_gitignore and target_path.is_dir()) else []

    findings: list[dict[str, Any]] = []
    suppressed_findings: list[dict[str, Any]] = []
    expired_suppressions: list[dict[str, Any]] = []
    invalid_suppressions: list[dict[str, Any]] = []
    inventory_components: list[dict[str, Any]] = []
    inaccessible_files: list[dict[str, str]] = []
    partially_decoded_files: list[dict[str, str]] = []
    parser_warnings: list[dict[str, str]] = []
    unsupported_files: list[str] = []
    excluded_paths: list[dict[str, str]] = []
    skipped_files_breakdown: dict[str, int] = {
        "excluded_dirs": 0,
        "excluded_skill_dirs": 0,
        "excluded_by_scope": 0,
        "excluded_by_gitignore": 0,
        "external_or_broken_symlinks": 0,
        "lockfiles": 0,
        "non_code_assets": 0,
        "binary_or_oversized": 0,
        "unsupported_extensions": 0,
    }
    excluded_skill_rel_dirs = [sd.relative_to(root_base).as_posix() for sd in installed_skill_dirs]
    for sd_rel in excluded_skill_rel_dirs:
        excluded_paths.append({"path": sd_rel, "reason": "independently resolved CryptoGuard installation root"})

    languages_seen: set[str] = set()
    rules_executed_ids: set[str] = set()
    errors: list[str] = []

    candidate_files, files_discovered, files_skipped = _discover_candidate_files(
        target_path,
        root_base,
        installed_skill_dirs,
        exclusion_list,
        gitignore_patterns,
        skipped_files_breakdown,
        excluded_paths,
        inaccessible_files,
        parser_warnings,
        errors,
    )

    dedup = _SpanDeduplicator()
    files_scanned = 0
    for fpath in candidate_files:
        status, decoded = _read_candidate_file(
            fpath,
            target_path,
            root_base,
            installed_skill_dirs,
            exclusion_list,
            gitignore_patterns,
            skipped_files_breakdown,
            excluded_paths,
            inaccessible_files,
            partially_decoded_files,
            parser_warnings,
            unsupported_files,
            errors,
        )
        if status == "skipped":
            files_skipped += 1
            continue
        if status != "ok" or decoded is None:
            continue
        rel, lang, rel_path, raw_lines, bounded_raw_lines, bounded_text = decoded
        files_scanned += 1
        languages_seen.add(lang)
        _scan_single_file(
            fpath_name=fpath.name,
            rel=rel,
            lang=lang,
            rel_path=rel_path,
            raw_lines=raw_lines,
            bounded_raw_lines=bounded_raw_lines,
            bounded_text=bounded_text,
            active_rules=active_rules,
            dedup=dedup,
            ts=ts,
            suppression_reference_date=suppression_reference_date,
            rules_executed_ids=rules_executed_ids,
            inventory_components=inventory_components,
            findings=findings,
            suppressed_findings=suppressed_findings,
            expired_suppressions=expired_suppressions,
            invalid_suppressions=invalid_suppressions,
            parser_warnings=parser_warnings,
            errors=errors,
        )

    return _finalize_scan_summary(
        assessment_id=assessment_id,
        ts=ts,
        active_rules=active_rules,
        rules_executed_ids=rules_executed_ids,
        files_discovered=files_discovered,
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        skipped_files_breakdown=skipped_files_breakdown,
        excluded_paths=excluded_paths,
        excluded_skill_rel_dirs=excluded_skill_rel_dirs,
        languages_seen=languages_seen,
        inaccessible_files=inaccessible_files,
        partially_decoded_files=partially_decoded_files,
        parser_warnings=parser_warnings,
        unsupported_files=unsupported_files,
        findings=findings,
        suppressed_findings=suppressed_findings,
        expired_suppressions=expired_suppressions,
        invalid_suppressions=invalid_suppressions,
        baseline=baseline,
        inventory_components=inventory_components,
        errors=errors,
    )













