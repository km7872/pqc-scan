"""Walk a directory tree and record public-key algorithm references."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field

from pqc_scan.rules import (
    CLASSICAL_ALGORITHMS,
    JWT_ALGORITHMS,
    MAX_FILE_BYTES,
    PQC_ALGORITHMS,
    PRIVATE_KEY_MARKERS,
    SCAN_EXTENSIONS,
    SECRET_NAME,
    SKIP_DIR_NAMES,
    TLS_CIPHER,
)


@dataclass
class Finding:
    path: str
    line: int
    algorithm: str
    family: str
    kind: str
    severity: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    skipped: list[dict] = field(default_factory=list)

    def classical(self) -> list[Finding]:
        return [item for item in self.findings if item.kind in {"classical", "hybrid"}]

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "skipped": self.skipped,
            "findings": [item.to_dict() for item in self.findings],
        }


def _relative(root: str, path: str) -> str:
    rel = os.path.relpath(path, root)
    return rel.replace(os.sep, "/")


def _is_secret_path(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    return SECRET_NAME.search("/" + name) is not None


def _contained(root_real: str, path: str) -> bool:
    real = os.path.realpath(path)
    prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep
    return real == root_real or real.startswith(prefix)


def include_directory(name: str) -> bool:
    """Vendored and VCS metadata directories are not walked. `.github` is."""
    return name not in SKIP_DIR_NAMES


def _skip(result: ScanResult, rel: str, reason: str) -> None:
    result.files_skipped += 1
    result.skipped.append({"path": rel, "reason": reason})


def _overlaps(span: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < other_end and end > other_start for other_start, other_end in spans)


def _scan_line(line: str) -> list[tuple[str, str, str, tuple[int, int]]]:
    """Return (algorithm, family, bucket, span) for one line.

    bucket is 'jwt', 'tls', 'classical', or 'pqc'.
    """
    found: list[tuple[str, str, str, tuple[int, int]]] = []
    occupied: list[tuple[int, int]] = []

    for match in TLS_CIPHER.finditer(line):
        span = match.span()
        occupied.append(span)
        found.append((match.group(0), "tls", "tls", span))

    for match in JWT_ALGORITHMS.finditer(line):
        span = match.span()
        if _overlaps(span, occupied):
            continue
        occupied.append(span)
        found.append((match.group(0), "jwt", "jwt", span))

    for pattern, name, family in CLASSICAL_ALGORITHMS:
        for match in pattern.finditer(line):
            span = match.span()
            if _overlaps(span, occupied):
                continue
            occupied.append(span)
            found.append((name, family, "classical", span))

    for match in PQC_ALGORITHMS.finditer(line):
        span = match.span()
        if _overlaps(span, occupied):
            continue
        found.append((match.group(0), "pqc", "pqc", span))

    return found


def _findings_for_line(rel: str, line_no: int, line: str) -> list[Finding]:
    matches = _scan_line(line)
    has_pqc = any(bucket == "pqc" for _, _, bucket, _ in matches)
    has_classical = any(bucket != "pqc" for _, _, bucket, _ in matches)
    hybrid = has_pqc and has_classical
    items: list[Finding] = []

    for algorithm, family, bucket, _span in matches:
        if bucket == "pqc" and not has_classical:
            items.append(
                Finding(
                    path=rel,
                    line=line_no,
                    algorithm=algorithm,
                    family="pqc",
                    kind="pqc",
                    severity="info",
                    message=(
                        "Post-quantum algorithm name is present. "
                        "Confirm the library actually implements it and that "
                        "callers are not still negotiating a classical algorithm."
                    ),
                )
            )
            continue
        if bucket == "pqc":
            continue

        if hybrid:
            items.append(
                Finding(
                    path=rel,
                    line=line_no,
                    algorithm=algorithm,
                    family=family,
                    kind="hybrid",
                    severity="low",
                    message=(
                        f"{algorithm} appears beside a post-quantum name. "
                        "Confirm the post-quantum half is required, not only advertised."
                    ),
                )
            )
            continue

        if bucket == "jwt":
            severity = "high"
            message = (
                f"JWT algorithm {algorithm} is classical public-key cryptography. "
                "Put it on the post-quantum migration inventory. "
                "This does not mean the token can be decrypted today."
            )
        elif bucket == "tls":
            severity = "high"
            message = (
                f"TLS policy names classical key exchange or authentication ({algorithm}). "
                "Prefer a TLS 1.3 group that includes ML-KEM, with a documented fallback."
            )
        else:
            severity = "medium"
            message = (
                f"{algorithm} is quantum-vulnerable public-key cryptography ({family}). "
                "Track it for migration; do not treat this hit as proof of a break."
            )
        items.append(
            Finding(
                path=rel,
                line=line_no,
                algorithm=algorithm,
                family=family,
                kind="classical",
                severity=severity,
                message=message,
            )
        )
    return items


def _scan_file(path: str, rel: str, result: ScanResult) -> None:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        _skip(result, rel, "unreadable")
        return

    if len(raw) > MAX_FILE_BYTES:
        _skip(result, rel, "too-large")
        return
    if b"\x00" in raw:
        _skip(result, rel, "binary")
        return

    text = raw.decode("utf-8", errors="replace")
    if any(marker in text for marker in PRIVATE_KEY_MARKERS):
        _skip(result, rel, "embedded-private-key")
        return

    result.files_scanned += 1
    for line_no, line in enumerate(text.splitlines(), start=1):
        result.findings.extend(_findings_for_line(rel, line_no, line))


def scan_path(root: str) -> ScanResult:
    """Scan root. root may be a file or a directory.

    Secret file names and vendored directories are not opened.
    """
    root = os.path.abspath(root)
    result = ScanResult(root=root)
    if not os.path.exists(root):
        raise FileNotFoundError(root)

    root_real = os.path.realpath(root)
    if os.path.isfile(root):
        rel = os.path.basename(root)
        if _is_secret_path(rel):
            _skip(result, rel, "secret-filename")
            return result
        if not _contained(root_real, root):
            _skip(result, rel, "outside-root")
            return result
        _scan_file(root, rel, result)
        return result

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if include_directory(name))
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = _relative(root, path)
            if not _contained(root_real, path):
                _skip(result, rel, "outside-root")
                continue
            if _is_secret_path(rel):
                _skip(result, rel, "secret-filename")
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in SCAN_EXTENSIONS:
                continue
            if name.endswith(".min.js") or name.endswith(".lock"):
                _skip(result, rel, "generated")
                continue
            _scan_file(path, rel, result)

    return result
