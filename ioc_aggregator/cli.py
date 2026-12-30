"""CLI: update / export / stats / search."""
from __future__ import annotations

import argparse
import os
import sys

from .config import load_env
from .export import FORMATS
from .feeds import ALL_FEEDS
from .http import FeedError
from .store import Store


def cmd_update(args, store: Store) -> int:
    """Pull from each enabled feed and upsert. One failing feed does not abort
    the others (graceful degradation)."""
    abusech_key = os.environ.get("ABUSECH_AUTH_KEY", "")
    otx_key = os.environ.get("OTX_API_KEY", "")

    selected = args.feeds or list(ALL_FEEDS.keys())
    overall_new = overall_upd = 0

    for name in selected:
        if name not in ALL_FEEDS:
            print(f"unknown feed: {name}", file=sys.stderr)
            continue
        try:
            feed = _build_feed(name, abusech_key, otx_key, args)
            iocs = feed.fetch()
            new, upd = store.upsert_many(iocs)
            store.set_feed_state(name, "ok", len(iocs))
            overall_new += new
            overall_upd += upd
            print(f"[{name}] fetched {len(iocs)} ioc(s): {new} new, {upd} updated")
        except FeedError as exc:
            store.set_feed_state(name, f"error: {exc}", 0)
            print(f"[{name}] SKIPPED: {exc}", file=sys.stderr)
        except Exception as exc:  # defensive: never let one feed crash the run
            store.set_feed_state(name, f"error: {exc}", 0)
            print(f"[{name}] unexpected error: {exc}", file=sys.stderr)

    print(f"\ndone: {overall_new} new, {overall_upd} updated across {len(selected)} feed(s)")
    return 0


def _build_feed(name, abusech_key, otx_key, args):
    cls = ALL_FEEDS[name]
    if name == "threatfox":
        return cls(abusech_key, days=args.days)
    if name == "urlhaus":
        return cls(abusech_key)
    if name == "otx":
        return cls(otx_key)
    return cls()


def cmd_export(args, store: Store) -> int:
    fmt = FORMATS.get(args.format)
    if fmt is None:
        print(f"unknown format: {args.format}", file=sys.stderr)
        return 2
    types = args.type.split(",") if args.type else None
    out = fmt(store, types)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
        n = out.count("\n")
        print(f"wrote {args.output} ({n} lines)")
    else:
        sys.stdout.write(out)
    return 0


def cmd_stats(args, store: Store) -> int:
    s = store.stats()
    print(f"total IOCs: {s['total']}")
    print("\nby type:")
    for t, c in s["by_type"].items():
        print(f"  {t:8} {c}")
    print("\nby source:")
    for src, c in s["by_source"].items():
        print(f"  {src:12} {c}")
    print("\nfeeds:")
    for f in s["feeds"]:
        print(f"  {f['source']:12} last_run={f['last_run']} status={f['last_status']} count={f['last_count']}")
    return 0


def cmd_search(args, store: Store) -> int:
    rows = store.search(args.term)
    if not rows:
        print("no matches")
        return 0
    print(f"{len(rows)} match(es):")
    for r in rows:
        print(f"  [{r['ioc_type']}] {r['value']}  src={r['source']} "
              f"threat={r['threat']} last_seen={r['last_seen']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ioc-agg", description="Aggregate IOCs from open feeds.")
    p.add_argument("--db", default="iocs.db", help="SQLite database path")
    p.add_argument("--env", default=".env", help="path to .env with API keys")
    sub = p.add_subparsers(dest="command", required=True)

    up = sub.add_parser("update", help="pull IOCs from feeds")
    up.add_argument("--feeds", nargs="*", help="subset of feeds (default: all)")
    up.add_argument("--days", type=int, default=3, help="ThreatFox lookback days (1-7)")
    up.set_defaults(func=cmd_update)

    ex = sub.add_parser("export", help="export blocklists")
    ex.add_argument("--format", required=True, choices=list(FORMATS.keys()))
    ex.add_argument("--type", help="comma-separated ioc types to include (e.g. ip,domain)")
    ex.add_argument("--output", "-o", help="output file (default: stdout)")
    ex.set_defaults(func=cmd_export)

    st = sub.add_parser("stats", help="show database stats")
    st.set_defaults(func=cmd_stats)

    se = sub.add_parser("search", help="search IOCs by value/threat/tag")
    se.add_argument("term")
    se.set_defaults(func=cmd_search)
    return p


def run(argv=None) -> int:
    args = build_parser().parse_args(argv)
    load_env(args.env)
    store = Store(args.db)
    try:
        return args.func(args, store)
    finally:
        store.close()


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
