"""URLhaus (abuse.ch) feed adapter.

Endpoint (verified live against urlhaus-api.abuse.ch, Dec 2026):
  GET https://urlhaus-api.abuse.ch/v1/urls/recent/
  header: Auth-Key: <key>            (MANDATORY since 2025-06-30)
  NOTE: this endpoint expects GET (a POST returns 405 /
  query_status "http_get_expected"), unlike ThreatFox which is POST.

Response:
  {"query_status": "ok", "urls": [ {url, url_status, host, date_added,
     threat, tags, urlhaus_reference, ...}, ... ]}

URLhaus is URL-centric; we emit the URL and, when the host is an IP or domain,
also emit that host as its own IOC so blocklists can use either.
"""
from __future__ import annotations

from ..http import FeedError, RateLimiter, request_json
from ..models import IOC, classify
from ..normalize import make_ioc

API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"


class URLhausFeed:
    name = "urlhaus"

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.limiter = RateLimiter(min_interval=1.5)

    def fetch(self) -> list[IOC]:
        if not self.api_key:
            raise FeedError("urlhaus: ABUSECH_AUTH_KEY not set (required)")
        resp = request_json(
            API_URL,
            method="GET",
            headers={"Auth-Key": self.api_key},
            limiter=self.limiter,
        )
        if resp.get("query_status") != "ok":
            raise FeedError(f"urlhaus: query_status={resp.get('query_status')}")
        return list(self._parse(resp.get("urls") or []))

    def _parse(self, urls: list):
        for row in urls:
            tags = ",".join(row.get("tags") or []) if isinstance(row.get("tags"), list) else (row.get("tags") or "")
            ref = row.get("urlhaus_reference", "")
            threat = row.get("threat", "")
            first = row.get("date_added")

            url_ioc = make_ioc(
                row.get("url", ""), source=self.name, ioc_type="url",
                threat=threat, first_seen=first, tags=tags, reference=ref,
            )
            if url_ioc:
                yield url_ioc

            # Also surface the host (ip or domain) as its own indicator.
            host = (row.get("host") or "").strip()
            if host:
                htype = classify(host)
                if htype in ("ip", "domain"):
                    host_ioc = make_ioc(
                        host, source=self.name, ioc_type=htype,
                        threat=threat, first_seen=first, tags=tags, reference=ref,
                    )
                    if host_ioc:
                        yield host_ioc
