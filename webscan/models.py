"""Data models for scan targets and results.

Kept dependency-free (stdlib dataclasses) so the whole tool runs with no
`pip install`. Every probe returns one of the *Result objects below, and the
scanner aggregates them into a ScanResult.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Target:
    """A single web service to probe."""

    host: str
    port: int
    scheme: str  # "http" or "https"

    @property
    def url(self) -> str:
        default = 443 if self.scheme == "https" else 80
        netloc = self.host if self.port == default else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}/"


@dataclass
class HttpResult:
    status: int | None = None
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    title: str | None = None
    final_url: str | None = None
    error: str | None = None


@dataclass
class TlsResult:
    subject: str | None = None
    issuer: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    version: str | None = None
    error: str | None = None


@dataclass
class ScanResult:
    target: Target
    http: HttpResult = field(default_factory=HttpResult)
    tls: TlsResult | None = None
    technologies: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.target.url,
            "http": asdict(self.http),
            "tls": asdict(self.tls) if self.tls else None,
            "technologies": self.technologies,
        }
