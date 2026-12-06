# pqc-scan

## What it does

`pqc-scan` walks a folder and lists quantum-vulnerable public-key cryptography so you can plan a post-quantum migration. It looks for JWT algorithms such as `RS256` and `ES256`, names such as `RSA`, `ECDSA`, `ECDH`, `Ed25519`, and `X25519`, and TLS cipher names that still use those algorithms. Post-quantum names such as `ML-KEM` and `ML-DSA` are reported as informational.

It uses the Python standard library only and does not upload anything. Reports contain the file path, line number, and algorithm name. Environment files and private-key filenames are not opened.

A hit means the name appeared in a file. It does not mean the key is broken, and it does not mean an organization failed SOC 2 or ISO 27001.

## How to use it

Requires Python 3.9 or newer.

```bash
git clone https://github.com/km7872/pqc-scan.git
cd pqc-scan
python3 -m pqc_scan /path/to/repo
python3 -m pqc_scan /path/to/repo --format json
```

Exit code `0` means no classical public-key hits. Exit code `1` means there are items to review. Exit code `2` means the path does not exist.

Run the tests with:

```bash
python3 -m unittest discover -s tests
```

## Contributing

Collaborators and improvements are welcome. Open an issue or a pull request for a missed algorithm, a false positive, a clearer report, or another test. The scan should stay deterministic and should keep skipping secret-named files.
