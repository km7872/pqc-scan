# pqc-scan

Local inventory of quantum-vulnerable public-key cryptography. Standard library only. Nothing is uploaded.

```bash
python3 -m pqc_scan /path/to/repo
python3 -m pqc_scan /path/to/repo --format json
python3 -m unittest discover -s tests
```

Exit code `1` means the tree has classical or hybrid public-key hits to review. Exit code `0` means none were found. Exit code `2` means the path does not exist.

## What it flags

- JWT algorithms `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA`
- `RSA`, `ECDSA`, `ECDH` / `ECDHE`, `Ed25519`, `Ed448`, `X25519`, `X448`
- TLS cipher names that authenticate or exchange keys with RSA, ECDSA, or DSS
- Hybrid lines, where a classical name and a post-quantum name share a line
- Post-quantum names (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `FN-DSA`, and common hybrid group names) as informational

AES, SHA-256, HMAC, and JWT `HS256` are not flagged. A clean scan is not a certificate of post-quantum readiness.

## What it does not read

The scanner does not open environment files (`.env`, `.env.*`, `*.env`) or private-key filenames (`id_rsa`, `*.pem`, `*.key`, and similar). A normal source file that contains a private-key header is read far enough to notice that header, then dropped, and its contents are not printed. It skips the `.git` directory, `node_modules`, virtualenvs, and other vendored directories. `.github` is scanned. Reports contain the path, line number, and algorithm name, not a copy of the line.

## Why a script, with a skill only as the launcher

Coding agents are good at deciding to run a check and at explaining the result. They are a poor place to put the check itself: a model can miss a file, open a secret while "being thorough," or turn a heuristic into a fake audit failure.

`python3 -m pqc_scan` is the tool. It is deterministic, testable, and safe to run in CI without an agent. The project skill at `.cursor/skills/pqc-scan/SKILL.md` only tells an agent to execute that command and how to talk about the result.

## Compliance

This does not decide SOC 2 or ISO 27001 status. Those frameworks do not currently fail an organization just for using RS256 or RSA. Use the report as inventory evidence for ISO/IEC 27001:2022 control 8.24 and SOC 2 CC6.1 / CC6.7. NIST IR 8547 is the usual transition reference (2030 / 2035). CNSA 2.0 applies to U.S. national security systems.

A hit does not mean the key is broken, and it does not mean a model can decrypt it.
