"""Render ScanResult lists as JSON or a human-readable table."""

from __future__ import annotations

import json

from .models import ScanResult


def expiry_warning(result: ScanResult, threshold: int | None) -> bool:
    """True if this result has a TLS cert expiring within `threshold` days."""
    return (
        threshold is not None
        and result.tls is not None
        and result.tls.days_remaining is not None
        and result.tls.days_remaining <= threshold
    )


def to_json(results: list[ScanResult], indent: int = 2, warn_expiry: int | None = None) -> str:
    payload = []
    for r in results:
        d = r.to_dict()
        if warn_expiry is not None:
            d["tls_expiry_warning"] = expiry_warning(r, warn_expiry)
        payload.append(d)
    return json.dumps(payload, indent=indent)


def _status_cell(result: ScanResult) -> str:
    if result.http.error:
        return "ERR"
    if result.http.status is None:
        return "?"
    return str(result.http.status)


def to_table(results: list[ScanResult], warn_expiry: int | None = None) -> str:
    rows = [("URL", "STATUS", "TLS(days)", "TECH", "TITLE")]
    for r in results:
        tls_days = ""
        if r.tls and r.tls.days_remaining is not None:
            tls_days = str(r.tls.days_remaining)
            if expiry_warning(r, warn_expiry):
                tls_days += "!"
        elif r.tls and r.tls.error:
            tls_days = "err"
        rows.append(
            (
                r.target.url,
                _status_cell(r),
                tls_days,
                ",".join(r.technologies),
                (r.http.title or "")[:40],
            )
        )

    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = []
    for idx, row in enumerate(rows):
        line = "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))
        lines.append(line.rstrip())
        if idx == 0:
            lines.append("  ".join("-" * widths[i] for i in range(len(widths))))
    return "\n".join(lines)
