"""SQLite storage with dedup and incremental-update bookkeeping."""
from __future__ import annotations

import sqlite3
from typing import Iterable, Optional

from .models import IOC, now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
    ioc_type    TEXT NOT NULL,
    value       TEXT NOT NULL,
    source      TEXT NOT NULL,
    threat      TEXT DEFAULT '',
    first_seen  TEXT,
    last_seen   TEXT,
    confidence  INTEGER,
    tags        TEXT DEFAULT '',
    reference   TEXT DEFAULT '',
    added_at    TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    -- dedup key: one row per (type, value, source). Cross-source dedup is done
    -- at export time so we keep provenance per feed.
    PRIMARY KEY (ioc_type, value, source)
);
CREATE INDEX IF NOT EXISTS idx_iocs_type  ON iocs(ioc_type);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);

CREATE TABLE IF NOT EXISTS feed_state (
    source       TEXT PRIMARY KEY,
    last_run     TEXT,
    last_status  TEXT,
    last_count   INTEGER DEFAULT 0
);
"""


class Store:
    def __init__(self, path: str = "iocs.db"):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # -- upsert / dedup -----------------------------------------------------

    def upsert_many(self, iocs: Iterable[IOC]) -> tuple[int, int]:
        """Insert or update IOCs. Returns (new_rows, updated_rows).

        Dedup: the PRIMARY KEY (ioc_type, value, source) means re-seeing the
        same indicator from the same feed updates last_seen/updated_at instead
        of inserting a duplicate.
        """
        new = 0
        updated = 0
        ts = now_iso()
        cur = self.conn.cursor()
        for ioc in iocs:
            if ioc is None:          # adapters may yield None for invalid rows
                continue
            cur.execute(
                "SELECT 1 FROM iocs WHERE ioc_type=? AND value=? AND source=?",
                (ioc.ioc_type, ioc.value, ioc.source),
            )
            exists = cur.fetchone() is not None
            if exists:
                cur.execute(
                    """UPDATE iocs SET
                         threat=COALESCE(NULLIF(?,''), threat),
                         last_seen=?, confidence=COALESCE(?, confidence),
                         tags=COALESCE(NULLIF(?,''), tags),
                         reference=COALESCE(NULLIF(?,''), reference),
                         updated_at=?
                       WHERE ioc_type=? AND value=? AND source=?""",
                    (ioc.threat, ioc.last_seen or ts, ioc.confidence, ioc.tags,
                     ioc.reference, ts, ioc.ioc_type, ioc.value, ioc.source),
                )
                updated += 1
            else:
                cur.execute(
                    """INSERT INTO iocs
                       (ioc_type, value, source, threat, first_seen, last_seen,
                        confidence, tags, reference, added_at, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (ioc.ioc_type, ioc.value, ioc.source, ioc.threat,
                     ioc.first_seen or ts, ioc.last_seen or ts, ioc.confidence,
                     ioc.tags, ioc.reference, ts, ts),
                )
                new += 1
        self.conn.commit()
        return new, updated

    # -- feed state (incremental) ------------------------------------------

    def get_feed_state(self, source: str) -> Optional[sqlite3.Row]:
        cur = self.conn.execute(
            "SELECT * FROM feed_state WHERE source=?", (source,)
        )
        return cur.fetchone()

    def set_feed_state(self, source: str, status: str, count: int) -> None:
        self.conn.execute(
            """INSERT INTO feed_state (source, last_run, last_status, last_count)
               VALUES (?,?,?,?)
               ON CONFLICT(source) DO UPDATE SET
                 last_run=excluded.last_run,
                 last_status=excluded.last_status,
                 last_count=excluded.last_count""",
            (source, now_iso(), status, count),
        )
        self.conn.commit()

    # -- queries ------------------------------------------------------------

    def stats(self) -> dict:
        out = {"total": 0, "by_type": {}, "by_source": {}, "feeds": []}
        out["total"] = self.conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        for row in self.conn.execute(
            "SELECT ioc_type, COUNT(*) c FROM iocs GROUP BY ioc_type ORDER BY c DESC"
        ):
            out["by_type"][row["ioc_type"]] = row["c"]
        for row in self.conn.execute(
            "SELECT source, COUNT(*) c FROM iocs GROUP BY source ORDER BY c DESC"
        ):
            out["by_source"][row["source"]] = row["c"]
        for row in self.conn.execute("SELECT * FROM feed_state ORDER BY source"):
            out["feeds"].append(dict(row))
        return out

    def search(self, term: str) -> list[sqlite3.Row]:
        like = f"%{term}%"
        return self.conn.execute(
            """SELECT * FROM iocs
               WHERE value LIKE ? OR threat LIKE ? OR tags LIKE ?
               ORDER BY updated_at DESC LIMIT 500""",
            (like, like, like),
        ).fetchall()

    def iter_for_export(self, ioc_types: Optional[list[str]] = None):
        """Yield deduplicated (ioc_type, value) across sources for export."""
        if ioc_types:
            q = "SELECT DISTINCT ioc_type, value FROM iocs WHERE ioc_type IN ({}) ORDER BY ioc_type, value".format(
                ",".join("?" * len(ioc_types))
            )
            cur = self.conn.execute(q, ioc_types)
        else:
            cur = self.conn.execute(
                "SELECT DISTINCT ioc_type, value FROM iocs ORDER BY ioc_type, value"
            )
        yield from cur
