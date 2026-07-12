"""TLS probe: pull the peer certificate and report expiry health.

Connects with a validating context so `not_after` / issuer reflect the real
chain. Days-remaining is the headline number for recon dashboards.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..models import Target, TlsResult

_CERT_TIME_FMT = "%b %d %H:%M:%S %Y %Z"


def _flatten(name_tuples) -> str:
    parts = []
    for rdn in name_tuples:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def probe_tls(target: Target, timeout: float = 5.0) -> TlsResult:
    result = TlsResult()
    if target.scheme != "https":
        result.error = "not an https target"
        return result
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target.host, target.port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=target.host) as tls_sock:
                cert = tls_sock.getpeercert()
                result.version = tls_sock.version()

        result.subject = _flatten(cert.get("subject", []))
        result.issuer = _flatten(cert.get("issuer", []))
        not_after = cert.get("notAfter")
        if not_after:
            result.not_after = not_after
            expires = datetime.strptime(not_after, _CERT_TIME_FMT).replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            result.days_remaining = (expires - now).days
    except Exception as exc:  # noqa: BLE001
        result.error = f"{type(exc).__name__}: {exc}"
    return result
