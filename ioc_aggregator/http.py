"""Tiny HTTP client with rate limiting and graceful failure.

Standard library only (urllib). A single JSON POST/GET per feed does not justify
pulling in `requests`; what we do need — a request gap and clean error handling —
is a few lines here.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Optional


class FeedError(Exception):
    """A feed could not be fetched. Carries a human message; callers treat this
    as 'skip this feed, keep going' rather than crashing the whole run."""


class RateLimiter:
    """Simple minimum-interval limiter: ensures at least `min_interval` seconds
    between calls on the same limiter."""

    def __init__(self, min_interval: float = 1.0):
        self.min_interval = min_interval
        self._last = 0.0

    def wait(self) -> None:
        elapsed = time.monotonic() - self._last
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last = time.monotonic()


def request_json(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[dict] = None,
    data: Optional[bytes] = None,
    timeout: int = 30,
    retries: int = 3,
    backoff: float = 2.0,
    limiter: Optional[RateLimiter] = None,
) -> dict:
    """Make an HTTP request and parse JSON. Retries transient failures with
    exponential backoff; raises FeedError after exhausting retries."""
    headers = headers or {}
    last_exc: Optional[Exception] = None

    for attempt in range(1, retries + 1):
        if limiter:
            limiter.wait()
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(raw)
            except json.JSONDecodeError as exc:
                raise FeedError(f"{url}: response was not valid JSON: {exc}")
        except urllib.error.HTTPError as exc:
            # 4xx (bad key, bad request) won't be fixed by retrying -> fail fast.
            if 400 <= exc.code < 500:
                raise FeedError(f"{url}: HTTP {exc.code} {exc.reason} "
                                f"(check your API key / request)")
            last_exc = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc

        if attempt < retries:
            time.sleep(backoff ** attempt)

    raise FeedError(f"{url}: unreachable after {retries} attempts ({last_exc})")


def request_text(url: str, *, headers=None, timeout=30, retries=3,
                 backoff=2.0, limiter=None) -> str:
    """Like request_json but returns raw text (for CSV feeds)."""
    headers = headers or {}
    last_exc = None
    for attempt in range(1, retries + 1):
        if limiter:
            limiter.wait()
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if 400 <= exc.code < 500:
                raise FeedError(f"{url}: HTTP {exc.code} {exc.reason}")
            last_exc = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
        if attempt < retries:
            time.sleep(backoff ** attempt)
    raise FeedError(f"{url}: unreachable after {retries} attempts ({last_exc})")
