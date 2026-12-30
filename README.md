# ioc-aggregator

Aggregates indicators of compromise (IOCs) from open threat-intel feeds —
**abuse.ch URLhaus, abuse.ch ThreatFox, and AlienVault OTX** — normalises them
into one schema, deduplicates, stores them in SQLite, and exports blocklists for
pi-hole / pfSense / plain / CSV.

Standard-library only (no third-party runtime dependencies).

## Feeds & endpoints

Endpoints were verified live against the providers (Dec 2026), not written from
memory. **abuse.ch made authentication mandatory on 2025-06-30** — URLhaus and
ThreatFox both require an `Auth-Key`.

| Feed | Endpoint | Method | Auth |
| --- | --- | --- | --- |
| ThreatFox | `https://threatfox-api.abuse.ch/api/v1/` (`get_iocs`) | POST + JSON | `Auth-Key` header |
| URLhaus | `https://urlhaus-api.abuse.ch/v1/urls/recent/` | **GET** | `Auth-Key` header |
| OTX | `https://otx.alienvault.com/api/v1/pulses/subscribed` | GET | `X-OTX-API-KEY` header |

> URLhaus `recent/` expects **GET** — a POST returns `405 / http_get_expected`.
> ThreatFox, by contrast, is POST with a JSON body. (Caught during testing.)

## Setup

```bash
# no install needed for runtime; for tests:
pip install -r requirements.txt   # pytest

cp .env.example .env
# edit .env:
#   ABUSECH_AUTH_KEY=...   (free: https://auth.abuse.ch/  — used by URLhaus + ThreatFox)
#   OTX_API_KEY=...        (free: https://otx.alienvault.com/ -> Settings)
```

## Usage

```bash
# pull from all feeds (incremental: re-running updates existing rows, no dups)
python -m ioc_aggregator.cli update

# only some feeds, ThreatFox 7-day lookback
python -m ioc_aggregator.cli update --feeds threatfox urlhaus --days 7

# stats
python -m ioc_aggregator.cli stats

# search by value / threat / tag
python -m ioc_aggregator.cli search CobaltStrike

# export blocklists
python -m ioc_aggregator.cli export --format plain  --type ip,domain -o block.txt
python -m ioc_aggregator.cli export --format csv    -o iocs.csv
python -m ioc_aggregator.cli export --format pihole -o pihole.list
python -m ioc_aggregator.cli export --format pfsense -o pfsense.txt
```

Global flags: `--db <path>` (default `iocs.db`), `--env <path>` (default `.env`).

### Example output (stats)

```
total IOCs: 5
by type:   ip 2   domain 1   url 1   sha256 1
by source: otx 2  threatfox 2  urlhaus 1
feeds:     threatfox last_run=... status=ok count=3
```

## Unified schema

Every feed value is normalised into one `IOC` shape before storage:

| field | meaning |
| --- | --- |
| `ioc_type` | one of `ip, domain, url, md5, sha1, sha256` |
| `value` | canonicalised indicator (see normalisation) |
| `source` | `urlhaus` / `threatfox` / `otx` |
| `threat` | malware family / threat label |
| `first_seen` / `last_seen` | ISO-8601 UTC |
| `confidence` | 0–100 when the feed provides it |
| `tags`, `reference` | feed tags; link back to the entry |

**Normalisation** (so equivalent indicators collapse on dedup): refang
(`1[.]2[.]3[.]4` → `1.2.3.4`, `hxxp` → `http`); lowercase hosts and hashes;
drop trailing `.` and leading `*.` on domains; URLs lowercase scheme+host, drop
fragment and a bare trailing `/`; `ip:port` → bare IP.

## Database schema (SQLite)

```sql
CREATE TABLE iocs (
    ioc_type, value, source,          -- PRIMARY KEY (ioc_type, value, source)
    threat, first_seen, last_seen,
    confidence, tags, reference,
    added_at, updated_at
);
CREATE TABLE feed_state (             -- incremental bookkeeping
    source PRIMARY KEY, last_run, last_status, last_count
);
```

**Dedup model:** one row per `(ioc_type, value, source)` — re-seeing the same
indicator from the same feed is an UPDATE (refreshes `last_seen`), not a new
row, so provenance per feed is preserved. **Export deduplicates across sources**
(`SELECT DISTINCT ioc_type, value`), so a block list has each indicator once.

## Reliability

- **Rate limiting:** a minimum interval between calls per feed (`RateLimiter`).
- **Retries:** transient network/5xx errors retry with exponential backoff; 4xx
  (bad key / bad request) fail fast.
- **Graceful degradation:** a feed that is down or missing its key is *skipped*
  with a clear message and recorded in `feed_state`; the other feeds still run
  and the process exits 0. One broken feed never aborts the update.

## Tests

```bash
pytest
```

21 tests covering normalisation (refang, canonical forms, classification),
dedup (same-source update vs cross-source provenance, normalisation collapse,
mixed batches), the feed adapters (parsing the documented ThreatFox/URLhaus/OTX
response shapes via mocked HTTP, unknown-type skipping, missing-key errors), and
all four export formats.

## Testing status

Runs end-to-end: the CLI was exercised against the **live** abuse.ch endpoints
(with an invalid key, to confirm graceful 403/405 handling) and on a seeded DB
for `stats` / `search` / `export` (all four formats, cross-source dedup
verified). Endpoints, methods, and auth requirements were confirmed against the
live APIs — this is how the URLhaus GET-vs-POST issue was caught. A full pull of
real IOCs requires your own free API keys.

## Disclaimer

For defensive use. Respect each feed's terms of use and fair-use limits
(abuse.ch, OTX). Review IOCs before enforcing blocks in production.

## License

MIT.
