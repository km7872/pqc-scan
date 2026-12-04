---
name: pqc-scan
description: >-
  Inventories quantum-vulnerable public-key cryptography in a local folder by
  running the pqc-scan script. Use when the user asks to scan a repo or
  directory for PQC readiness, RS256, ES256, RSA, ECDSA, ECDH, JWT signing
  algorithms, or TLS cipher policies, or asks whether cryptography needs a
  post-quantum migration review.
---

# PQC scan

Run the scanner. Do not reimplement it by searching the tree yourself.

## Run

From the `pqc-scan` repo (or any checkout that contains the `pqc_scan` package):

```bash
python3 -m pqc_scan <path>
python3 -m pqc_scan <path> --format json
```

`<path>` is the folder or file the user named. Use `.` only when they mean the current directory. Exit code 0 means no classical public-key hits. Exit code 1 means there are review items. Exit code 2 means the path does not exist.

## Do not

- Do not open `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, or other secret files. The script skips them. If a report is missing those paths, that is success.
- Do not grep, cat, or paste tokens, private keys, or environment values to "confirm" a hit.
- Do not send the report, source, or keys to a network service.
- Do not rewrite keys or production crypto config unless the user asks for a patch after seeing the report.
- Do not say the organization failed SOC 2 or ISO 27001. Do not say AI or a quantum computer can decrypt the finding today.

## How to explain a hit

A hit means the file names classical public-key cryptography (RSA, ECDSA, ECDH, Ed25519, X25519, JWT `RS*` / `PS*` / `ES*` / `EdDSA`, or a TLS cipher using those). That belongs on a migration inventory.

Say this, briefly:

- ISO/IEC 27001:2022 A.8.24 and SOC 2 CC6.1 / CC6.7 expect a cryptography policy and evidence. They do not automatically fail RS256.
- NIST IR 8547 is the transition timeline usually cited: 2030 for new classical public-key use, 2035 to retire it. CNSA 2.0 is for U.S. national security systems.
- Symmetric algorithms (AES, SHA-256, HMAC, `HS256`) are out of scope and are not a clean bill of health.
- A `pqc` info line means a post-quantum name appeared. A `hybrid` line still needs a human to confirm the post-quantum half is required.

Quote the script's path, line, algorithm, and severity. Do not quote file contents.
