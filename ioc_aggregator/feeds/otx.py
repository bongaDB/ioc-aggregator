"""AlienVault OTX feed adapter.

Endpoint (OTX DirectConnect API):
  GET https://otx.alienvault.com/api/v1/pulses/subscribed?limit=N&page=P
      [&modified_since=ISO8601]   <- used for incremental updates
  header: X-OTX-API-KEY: <key>

Each pulse carries an "indicators" list; each indicator has a "type" and
"indicator" value. OTX indicator types are mapped to our schema below.
Pagination follows the "next" field until it is null.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlencode

from ..http import FeedError, RateLimiter, request_json
from ..models import IOC
from ..normalize import make_ioc

BASE = "https://otx.alienvault.com/api/v1/pulses/subscribed"

# OTX indicator type -> our canonical type
TYPE_MAP = {
    "IPv4": "ip",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "URI": "url",
    "FileHash-MD5": "md5",
    "FileHash-SHA1": "sha1",
    "FileHash-SHA256": "sha256",
}


class OTXFeed:
    name = "otx"

    def __init__(self, api_key: str, max_pages: int = 5, limit: int = 50):
        self.api_key = api_key
        self.max_pages = max_pages
        self.limit = limit
        self.limiter = RateLimiter(min_interval=1.0)

    def fetch(self, modified_since: Optional[str] = None) -> list[IOC]:
        if not self.api_key:
            raise FeedError("otx: OTX_API_KEY not set (required)")
        headers = {"X-OTX-API-KEY": self.api_key}
        out: list[IOC] = []
        page = 1
        params = {"limit": self.limit, "page": page}
        if modified_since:
            params["modified_since"] = modified_since
        url = f"{BASE}?{urlencode(params)}"

        while url and page <= self.max_pages:
            resp = request_json(url, headers=headers, limiter=self.limiter)
            for pulse in resp.get("results", []):
                out.extend(self._parse_pulse(pulse))
            nxt = resp.get("next")
            if not nxt:
                break
            url = nxt
            page += 1
        return out

    def _parse_pulse(self, pulse: dict):
        threat = pulse.get("name", "")
        tags = ",".join(pulse.get("tags") or []) if isinstance(pulse.get("tags"), list) else ""
        pulse_id = pulse.get("id", "")
        ref = f"https://otx.alienvault.com/pulse/{pulse_id}" if pulse_id else ""
        for ind in pulse.get("indicators", []):
            our_type = TYPE_MAP.get(ind.get("type", ""))
            if our_type is None:
                continue
            ioc = make_ioc(
                ind.get("indicator", ""),
                source=self.name,
                ioc_type=our_type,
                threat=threat,
                first_seen=ind.get("created"),
                tags=tags,
                reference=ref,
            )
            if ioc:
                yield ioc
