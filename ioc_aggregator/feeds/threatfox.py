"""ThreatFox (abuse.ch) feed adapter.

Endpoint (verified against threatfox.abuse.ch/api, Dec 2026):
  POST https://threatfox-api.abuse.ch/api/v1/
  header: Auth-Key: <key>            (MANDATORY since 2025-06-30)
  body:   {"query": "get_iocs", "days": N}   (N = 1..7, default 3)

Response:
  {"query_status": "ok", "data": [ {ioc, ioc_type, threat_type, malware,
     confidence_level, first_seen, last_seen, tags, reference, ...}, ... ]}

ThreatFox's ioc_type values map to our schema below. 'ip:port' is split to the
bare IP.
"""
from __future__ import annotations

import json
from typing import Optional

from ..http import FeedError, RateLimiter, request_json
from ..models import IOC
from ..normalize import make_ioc

API_URL = "https://threatfox-api.abuse.ch/api/v1/"

# ThreatFox ioc_type -> our canonical type
TYPE_MAP = {
    "ip:port": "ip",
    "domain": "domain",
    "url": "url",
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
}


class ThreatFoxFeed:
    name = "threatfox"

    def __init__(self, api_key: str, days: int = 3):
        self.api_key = api_key
        self.days = max(1, min(7, days))
        self.limiter = RateLimiter(min_interval=1.5)

    def fetch(self) -> list[IOC]:
        if not self.api_key:
            raise FeedError("threatfox: ABUSECH_AUTH_KEY not set (required)")
        body = json.dumps({"query": "get_iocs", "days": self.days}).encode()
        resp = request_json(
            API_URL,
            method="POST",
            headers={"Auth-Key": self.api_key, "Content-Type": "application/json"},
            data=body,
            limiter=self.limiter,
        )
        if resp.get("query_status") != "ok":
            raise FeedError(f"threatfox: query_status={resp.get('query_status')}")
        return list(self._parse(resp.get("data") or []))

    def _parse(self, data: list):
        for row in data:
            raw_type = row.get("ioc_type", "")
            our_type = TYPE_MAP.get(raw_type)
            if our_type is None:
                continue
            value = row.get("ioc", "")
            if our_type == "ip" and ":" in value:
                value = value.split(":")[0]  # strip :port
            ioc = make_ioc(
                value,
                source=self.name,
                ioc_type=our_type,
                threat=row.get("malware_printable") or row.get("threat_type", ""),
                first_seen=row.get("first_seen"),
                last_seen=row.get("last_seen"),
                confidence=_as_int(row.get("confidence_level")),
                tags=",".join(row.get("tags") or []) if isinstance(row.get("tags"), list) else (row.get("tags") or ""),
                reference=row.get("reference") or f"https://threatfox.abuse.ch/ioc/{row.get('id','')}/",
            )
            if ioc:
                yield ioc


def _as_int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
