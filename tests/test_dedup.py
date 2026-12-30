import os
import tempfile

from ioc_aggregator.models import IOC
from ioc_aggregator.normalize import make_ioc
from ioc_aggregator.store import Store


def _store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return Store(path), path


def test_same_ioc_same_source_dedups_to_update():
    store, path = _store()
    try:
        a = IOC(ioc_type="ip", value="1.2.3.4", source="otx", last_seen="2026-01-01")
        b = IOC(ioc_type="ip", value="1.2.3.4", source="otx", last_seen="2026-02-01")
        new1, upd1 = store.upsert_many([a])
        new2, upd2 = store.upsert_many([b])
        assert (new1, upd1) == (1, 0)
        assert (new2, upd2) == (0, 1)   # second time = update, not a dup row
        assert store.stats()["total"] == 1
    finally:
        store.close(); os.unlink(path)


def test_same_value_different_source_kept_separately():
    store, path = _store()
    try:
        store.upsert_many([
            IOC(ioc_type="ip", value="1.2.3.4", source="otx"),
            IOC(ioc_type="ip", value="1.2.3.4", source="threatfox"),
        ])
        # provenance kept: two rows, one per source...
        assert store.stats()["total"] == 2
        # ...but export dedups across sources to one line.
        exported = list(store.iter_for_export(["ip"]))
        assert len(exported) == 1
        assert exported[0]["value"] == "1.2.3.4"
    finally:
        store.close(); os.unlink(path)


def test_normalization_collapses_equivalent_indicators():
    store, path = _store()
    try:
        # "EVIL.COM." and "evil.com" must become the same stored value.
        i1 = make_ioc("EVIL.COM.", source="otx")
        i2 = make_ioc("evil.com", source="otx")
        store.upsert_many([i1, i2])
        assert store.stats()["total"] == 1
    finally:
        store.close(); os.unlink(path)


def test_batch_mixed_new_and_updated():
    store, path = _store()
    try:
        store.upsert_many([IOC(ioc_type="domain", value="a.com", source="otx")])
        new, upd = store.upsert_many([
            IOC(ioc_type="domain", value="a.com", source="otx"),   # update
            IOC(ioc_type="domain", value="b.com", source="otx"),   # new
        ])
        assert (new, upd) == (1, 1)
    finally:
        store.close(); os.unlink(path)


def test_search_and_stats():
    store, path = _store()
    try:
        store.upsert_many([
            IOC(ioc_type="ip", value="9.9.9.9", source="otx", threat="CobaltStrike"),
            IOC(ioc_type="domain", value="c2.evil.com", source="threatfox", threat="Emotet"),
        ])
        s = store.stats()
        assert s["total"] == 2
        assert s["by_type"]["ip"] == 1
        assert s["by_source"]["threatfox"] == 1
        assert len(store.search("CobaltStrike")) == 1
        assert len(store.search("evil")) == 1
    finally:
        store.close(); os.unlink(path)
