"""Technology fingerprinting from HTTP response headers.

Rule-based and deliberately simple: each rule looks at one header and, if a
substring (or regex) matches, adds a technology label. Extending coverage means
adding rows to _RULES — a natural place to practice small, test-driven edits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import HttpResult


@dataclass(frozen=True)
class Rule:
    header: str
    pattern: str
    technology: str
    regex: bool = False


_RULES: list[Rule] = [
    Rule("server", "nginx", "nginx"),
    Rule("server", "apache", "Apache"),
    Rule("server", "cloudflare", "Cloudflare"),
    Rule("server", "gunicorn", "Gunicorn"),
    Rule("x-powered-by", "php", "PHP"),
    Rule("x-powered-by", "express", "Express"),
    Rule("x-powered-by", "asp.net", "ASP.NET"),
    Rule("x-generator", "wordpress", "WordPress"),
    Rule("x-generator", "drupal", "Drupal"),
    Rule("set-cookie", "laravel_session", "Laravel"),
    Rule("set-cookie", "csrftoken", "Django"),
    Rule("via", r"varnish", "Varnish", regex=True),
]


def fingerprint(http: HttpResult) -> list[str]:
    found: list[str] = []
    for rule in _RULES:
        value = http.headers.get(rule.header)
        if not value:
            continue
        haystack = value.lower()
        needle = rule.pattern.lower()
        matched = re.search(needle, haystack) if rule.regex else needle in haystack
        if matched and rule.technology not in found:
            found.append(rule.technology)
    return found
