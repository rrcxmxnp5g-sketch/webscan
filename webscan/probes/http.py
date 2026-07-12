"""HTTP probe: fetch status line, headers, and page <title>.

Uses only stdlib http.client so there are no external dependencies. Follows a
single redirect hop (enough to see where a bare host lands) and extracts the
document title with a small regex — good enough for recon, not a full parser.
"""

from __future__ import annotations

import http.client
import re
import ssl
from urllib.parse import urlsplit

from ..models import Target, HttpResult

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_USER_AGENT = "webscan/0.1 (+recon)"


def _connect(scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    if scheme == "https":
        ctx = ssl.create_default_context()
        # Recon tool: we still want a result from hosts with self-signed/expired
        # certs, so cert validation is intentionally relaxed here. The TLS probe
        # reports real certificate health separately.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def probe_http(target: Target, timeout: float = 5.0) -> HttpResult:
    result = HttpResult()
    try:
        conn = _connect(target.scheme, target.host, target.port, timeout)
        conn.request("GET", "/", headers={"User-Agent": _USER_AGENT, "Accept": "*/*"})
        resp = conn.getresponse()
        result.status = resp.status
        result.reason = resp.reason
        result.headers = {k.lower(): v for k, v in resp.getheaders()}

        body = resp.read(65536)
        conn.close()

        if result.status in (301, 302, 303, 307, 308):
            location = result.headers.get("location")
            if location:
                result.final_url = location

        match = _TITLE_RE.search(body)
        if match:
            result.title = match.group(1).decode("utf-8", "replace").strip()
    except Exception as exc:  # noqa: BLE001 - recon should never crash on one host
        result.error = f"{type(exc).__name__}: {exc}"
    return result
