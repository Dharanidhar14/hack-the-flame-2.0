"""Shared, side-effect-free HTTP User-Agent identity helper for legitimate SEC EDGAR access.

Only sends the validated TRUSTSEARCH_SEC_CONTACT address on HTTPS exact `sec.gov`
or genuine `.sec.gov` subdomains. Never logs, stores, caches, or forwards the
contact to any non-SEC hostname, redirect target, HTTP URL, or third party.
"""

from __future__ import annotations

import os
import re

from yarl import URL

DEFAULT_USER_AGENT = "TrustSearch/1.0 (+agent-search/1)"
SEC_ENV_VAR = "TRUSTSEARCH_SEC_CONTACT"

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$",
    re.ASCII,
)
_PLACEHOLDER_DOMAINS = frozenset({"example.com", "example.org", "example.net", "localhost"})
_PLACEHOLDER_SUFFIXES = (".example", ".invalid", ".test", ".localhost")
_PLACEHOLDER_LOCALS = frozenset({
    "placeholder", "noreply", "no-reply", "your-email", "youremail",
    "changeme", "replace-me", "todo", "dummy", "example",
})


def validate_sec_contact(raw: str | None) -> str | None:
    """Validate an honest contact email for SEC Fair Access; reject CRLF and placeholders."""
    if not isinstance(raw, str):
        return None
    if any(ch in raw for ch in ("\r", "\n", "\x00")) or len(raw.strip()) > 254:
        return None
    value = raw.strip()
    if not value or any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        return None
    if not _EMAIL_RE.fullmatch(value):
        return None
    local, domain = value.rsplit("@", 1)
    local_l = local.lower()
    domain_l = domain.lower()
    if local_l in _PLACEHOLDER_LOCALS:
        return None
    if domain_l in _PLACEHOLDER_DOMAINS or domain_l.endswith(_PLACEHOLDER_SUFFIXES):
        return None
    return value


def is_sec_url(url: str | URL) -> bool:
    """Return True strictly for HTTPS exact `sec.gov` or genuine `.sec.gov` subdomains."""
    try:
        parsed = url if isinstance(url, URL) else URL(str(url))
    except (ValueError, TypeError):
        return False
    if parsed.scheme.lower() != "https" or parsed.user is not None:
        return False
    raw_host = (parsed.raw_host or "").lower()
    if not raw_host or raw_host.endswith("."):
        return False
    return raw_host == "sec.gov" or raw_host.endswith(".sec.gov")


def sec_user_agent(default: str = DEFAULT_USER_AGENT) -> str:
    """Return declared TrustSearch SEC User-Agent only when TRUSTSEARCH_SEC_CONTACT is valid."""
    contact = validate_sec_contact(os.environ.get(SEC_ENV_VAR))
    if not contact:
        return default
    return f"TrustSearch/1.0 ({contact})"


def user_agent_for_url(url: str | URL, default: str = DEFAULT_USER_AGENT) -> str:
    """Select the SEC contact User-Agent strictly for HTTPS sec.gov hosts; else default."""
    if is_sec_url(url):
        return sec_user_agent(default=default)
    return default
