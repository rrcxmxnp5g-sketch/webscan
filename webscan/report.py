"""Render ScanResult lists as JSON or a human-readable table."""

from __future__ import annotations

import json

from .models import ScanResult


def to_json(results: list[ScanResult], indent: int = 2) -> str:
    return json.dumps([r.to_dict() for r in results], indent=indent)


def _status_cell(result: ScanResult) -> str:
    if result.http.error:
        return "ERR"
    if result.http.status is None:
        return "?"
    return str(result.http.status)


def to_table(results: list[ScanResult]) -> str:
    rows = [("URL", "STATUS", "TLS(days)", "TECH", "TITLE")]
    for r in results:
        tls_days = ""
        if r.tls and r.tls.days_remaining is not None:
            tls_days = str(r.tls.days_remaining)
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
