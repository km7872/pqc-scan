"""Text and JSON renderings of a scan. Snippets of file contents are never included."""

from __future__ import annotations

import json

from pqc_scan.rules import COMPLIANCE_NOTE
from pqc_scan.scanner import ScanResult

_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def to_json(result: ScanResult) -> str:
    payload = result.to_dict()
    payload["compliance_note"] = COMPLIANCE_NOTE
    payload["needs_review"] = bool(result.classical())
    return json.dumps(payload, indent=2)


def to_text(result: ScanResult) -> str:
    lines = [
        "pqc-scan inventory",
        f"root: {result.root}",
        f"files scanned: {result.files_scanned}",
        f"files skipped: {result.files_skipped}",
        "",
    ]
    review = sorted(
        result.classical(),
        key=lambda item: (_ORDER.get(item.severity, 9), item.path, item.line, item.algorithm),
    )
    pqc = [item for item in result.findings if item.kind == "pqc"]

    if not review:
        lines.append("No classical public-key algorithms found in the scanned files.")
    else:
        lines.append(
            f"Review items: {len(review)} classical or hybrid public-key reference(s)."
        )
        lines.append("")
        for item in review:
            lines.append(
                f"[{item.severity}] {item.path}:{item.line} {item.algorithm} ({item.kind}, {item.family})"
            )
            lines.append(f"  {item.message}")
        lines.append("")

    if pqc:
        lines.append(f"Post-quantum names seen: {len(pqc)}")
        for item in pqc:
            lines.append(f"[info] {item.path}:{item.line} {item.algorithm}")
        lines.append("")

    named = [item for item in result.skipped if item["reason"] == "secret-filename"]
    embedded = [item for item in result.skipped if item["reason"] == "embedded-private-key"]
    if named:
        lines.append("Not opened, because the filename looks like a secret:")
        for item in named:
            lines.append(f"  {item['path']}")
        lines.append("")
    if embedded:
        lines.append(
            "Opened only long enough to see a private-key header, then dropped. "
            "The contents were not printed:"
        )
        for item in embedded:
            lines.append(f"  {item['path']}")
        lines.append("")

    lines.append(COMPLIANCE_NOTE)
    return "\n".join(lines) + "\n"
