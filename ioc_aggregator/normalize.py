"""Normalisation: turn raw feed values into canonical IOC form.

Canonicalisation rules (applied before dedup so equivalent indicators collapse):
  - strip surrounding whitespace
  - domains/ips/hashes -> lowercase
  - hashes -> lowercase hex
  - domains -> drop a trailing dot, strip a leading "*." wildcard
  - urls -> lowercase scheme + host only, keep path/query case, drop fragment,
            drop a trailing slash on the bare-root path
  - defang reversal: hxxp -> http, [.] -> . , (.) -> .
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from .models import IOC, classify


def refang(value: str) -> str:
    """Undo common defanging so '1[.]2[.]3[.]4' and 'hxxp://x' normalise."""
    v = value.strip()
    v = v.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    v = v.replace("[:]", ":").replace("[://]", "://")
    if v.lower().startswith("hxxp"):
        v = "http" + v[4:]
    return v


def normalize_value(ioc_type: str, value: str) -> Optional[str]:
    """Return the canonical form of value for ioc_type, or None if invalid."""
    v = refang(value)
    if not v:
        return None

    if ioc_type in ("md5", "sha1", "sha256"):
        return v.lower()

    if ioc_type == "ip":
        return v.strip().lower()

    if ioc_type == "domain":
        d = v.lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        return d or None

    if ioc_type == "url":
        try:
            parts = urlsplit(v)
        except ValueError:
            return None
        if not parts.scheme or not parts.netloc:
            return None
        scheme = parts.scheme.lower()
        netloc = parts.netloc.lower()
        path = parts.path
        # a bare root "/" is noise; drop it so http://x/ == http://x
        if path == "/":
            path = ""
        # drop fragment, keep query
        return urlunsplit((scheme, netloc, path, parts.query, ""))

    return None


def make_ioc(
    raw_value: str,
    source: str,
    ioc_type: Optional[str] = None,
    **fields,
) -> Optional[IOC]:
    """Build a normalised IOC from a raw value. Type is auto-detected if not
    given. Returns None if the value can't be classified/normalised."""
    refanged = refang(raw_value)
    t = ioc_type or classify(refanged)
    if t is None:
        return None
    norm = normalize_value(t, refanged)
    if not norm:
        return None
    return IOC(ioc_type=t, value=norm, source=source, **fields)
