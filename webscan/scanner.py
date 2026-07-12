"""Scan orchestration: turn raw target strings into ScanResult objects.

Parsing is lenient (bare host, host:port, or full URL). Targets are probed
concurrently with a thread pool since the work is almost all network wait.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit

from .models import Target, ScanResult
from .probes.http import probe_http
from .probes.tls import probe_tls
from .probes.fingerprint import fingerprint


def parse_target(raw: str) -> Target:
    """Parse "host", "host:port", or "scheme://host:port/..." into a Target."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    scheme = parts.scheme or "http"
    host = parts.hostname
    if not host:
        raise ValueError(f"cannot parse target: {raw!r}")
    port = parts.port or (443 if scheme == "https" else 80)
    return Target(host=host, port=port, scheme=scheme)


def scan_one(target: Target, timeout: float = 5.0) -> ScanResult:
    result = ScanResult(target=target)
    result.http = probe_http(target, timeout=timeout)
    if target.scheme == "https":
        result.tls = probe_tls(target, timeout=timeout)
    result.technologies = fingerprint(result.http)
    return result


def scan(raw_targets: list[str], timeout: float = 5.0, concurrency: int = 8) -> list[ScanResult]:
    targets = [parse_target(t) for t in raw_targets]
    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(scan_one, t, timeout): t for t in targets}
        for fut in as_completed(futures):
            results.append(fut.result())
    # Preserve input order for stable, human-friendly output.
    order = {t.url: i for i, t in enumerate(targets)}
    results.sort(key=lambda r: order.get(r.target.url, 0))
    return results
