"""Unified IOC schema shared across all feeds."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

# The IOC types we normalise everything into.
IOC_TYPES = ("ip", "domain", "url", "md5", "sha1", "sha256")


@dataclass
class IOC:
    # Natural key for dedup: (ioc_type, value). value is already normalised.
    ioc_type: str
    value: str
    source: str                      # feed name: urlhaus | threatfox | otx
    threat: str = ""                 # malware family / threat label, if any
    first_seen: Optional[str] = None  # ISO8601 UTC
    last_seen: Optional[str] = None   # ISO8601 UTC
    confidence: Optional[int] = None  # 0-100 if the feed provides it
    tags: str = ""                   # comma-joined
    reference: str = ""              # link back to the feed entry

    def key(self) -> tuple[str, str]:
        return (self.ioc_type, self.value)


# --- validation / classification helpers -----------------------------------

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
)
_MD5 = re.compile(r"^[a-f0-9]{32}$")
_SHA1 = re.compile(r"^[a-f0-9]{40}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")


def classify(value: str) -> Optional[str]:
    """Best-effort type detection for a raw indicator string."""
    v = value.strip()
    if not v:
        return None
    if v.startswith(("http://", "https://")):
        return "url"
    low = v.lower()
    if _MD5.match(low):
        return "md5"
    if _SHA1.match(low):
        return "sha1"
    if _SHA256.match(low):
        return "sha256"
    if _IPV4.match(v) and _valid_ipv4(v):
        return "ip"
    if _DOMAIN.match(v):
        return "domain"
    return None


def _valid_ipv4(v: str) -> bool:
    return all(0 <= int(o) <= 255 for o in v.split("."))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
