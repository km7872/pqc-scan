"""Patterns for classical public-key algorithms and post-quantum names.

Symmetric algorithms (AES, SHA-256, HMAC, HS256) are omitted. Grover's
algorithm only reduces their security margin; they are not the Shor-style
public-key exposure this inventory is for.
"""

from __future__ import annotations

import re

# JWT / JOSE identifiers. ES256K is listed before ES256 so the longer name wins
# only because each pattern is separate; overlap is resolved by span length.
JWT_ALGORITHMS = re.compile(
    r"\b(?:RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256K|256|384|512)|EdDSA)\b"
)

# Word-boundary names. X25519 does not match inside X25519MLKEM768.
CLASSICAL_ALGORITHMS = (
    (re.compile(r"\bRSA(?:-\d+)?\b", re.IGNORECASE), "RSA", "signature-or-encryption"),
    (re.compile(r"\bECDSA\b", re.IGNORECASE), "ECDSA", "signature"),
    (re.compile(r"\bECDH(?:E)?\b", re.IGNORECASE), "ECDH", "key-exchange"),
    (re.compile(r"\bEd25519\b", re.IGNORECASE), "Ed25519", "signature"),
    (re.compile(r"\bEd448\b", re.IGNORECASE), "Ed448", "signature"),
    (re.compile(r"\bX25519\b"), "X25519", "key-exchange"),
    (re.compile(r"\bX448\b"), "X448", "key-exchange"),
)

# Cipher suite tokens in OpenSSL and IANA spelling.
TLS_CIPHER = re.compile(
    r"\b(?:TLS_|ECDHE-|ECDH-|DHE-|RSA-)[A-Za-z0-9_]*(?:RSA|ECDSA|DSS)[A-Za-z0-9_-]*\b"
)

# NIST names plus the hybrid identifiers already used in TLS deployments.
PQC_ALGORITHMS = re.compile(
    r"\b(?:ML-?KEM(?:-\d+)?|ML-?DSA(?:-\d+)?|SLH-?DSA(?:-\d+)?|FN-?DSA(?:-\d+)?"
    r"|Kyber\d*|Dilithium\d*|SPHINCS\+?|Falcon\d*"
    r"|X25519MLKEM\d+|SecP\d+r1MLKEM\d+)\b",
    re.IGNORECASE,
)

PRIVATE_KEY_MARKERS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
)

SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".next",
        ".tox",
        ".venv",
        ".mypy_cache",
        ".pytest_cache",
        "__pycache__",
        "node_modules",
        "venv",
        "vendor",
        "dist",
        "build",
        "target",
        "coverage",
        "out",
    }
)

SCAN_EXTENSIONS = frozenset(
    {
        ".c",
        ".cc",
        ".cfg",
        ".cnf",
        ".conf",
        ".cpp",
        ".cs",
        ".go",
        ".gradle",
        ".h",
        ".hcl",
        ".hpp",
        ".http",
        ".ini",
        ".java",
        ".js",
        ".json",
        ".jsx",
        ".kt",
        ".kts",
        ".md",
        ".mjs",
        ".php",
        ".policy",
        ".properties",
        ".proto",
        ".py",
        ".pyi",
        ".rb",
        ".rs",
        ".scala",
        ".swift",
        ".tf",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
        ".cjs",
        ".nginx",
    }
)

# Names that commonly hold secrets. Matched against the file name only.
SECRET_NAME = re.compile(
    r"(^|/)(\.env(\..*)?|.*\.env|id_rsa|id_dsa|id_ecdsa|id_ed25519|id_ed448"
    r"|credentials.*|secrets?\.(json|ya?ml|txt)|.*\.(pem|key|p12|pfx|jks|keystore|kdbx))$",
    re.IGNORECASE,
)

MAX_FILE_BYTES = 1_000_000

COMPLIANCE_NOTE = (
    "This is an inventory for review, not a certification result. "
    "SOC 2 and ISO/IEC 27001:2022 do not contain a control that fails an "
    "organization solely for using RS256, ES256, RSA, or ECDSA. "
    "The relevant evidence sits under ISO/IEC 27001:2022 Annex A control 8.24 "
    "(use of cryptography) and SOC 2 CC6.1 / CC6.7 (logical access and "
    "transmission protection): which algorithms you allow, where they are used, "
    "and how you will migrate them. NIST IR 8547 sets a transition target of "
    "2030 for new classical public-key deployments and 2035 for retiring legacy "
    "RSA, ECDSA, ECDH, DSA, and finite-field Diffie-Hellman. CNSA 2.0 applies "
    "to U.S. national security systems, not to a typical commercial SOC 2 audit. "
    "A finding here means the algorithm is quantum-vulnerable public-key "
    "cryptography and should be on the migration list. It does not mean the "
    "key is broken today, and it does not mean an AI model can decrypt it."
)
