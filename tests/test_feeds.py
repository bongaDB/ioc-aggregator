"""Feed-adapter parsing tests. HTTP is monkeypatched so no network is used;
the mock payloads mirror the documented API response shapes."""
import ioc_aggregator.feeds.threatfox as tf
import ioc_aggregator.feeds.urlhaus as uh
import ioc_aggregator.feeds.otx as otx
from ioc_aggregator.http import FeedError


def test_threatfox_parse(monkeypatch):
    payload = {
        "query_status": "ok",
        "data": [
            {"id": "1", "ioc": "1.2.3.4:443", "ioc_type": "ip:port",
             "malware_printable": "Cobalt Strike", "threat_type": "botnet_cc",
             "confidence_level": 75, "first_seen": "2026-12-01 00:00:00",
             "last_seen": "2026-12-02 00:00:00", "tags": ["cs", "c2"],
             "reference": "https://threatfox.abuse.ch/ioc/1/"},
            {"id": "2", "ioc": "evil.example.com", "ioc_type": "domain",
             "malware_printable": "Emotet", "confidence_level": 100,
             "tags": []},
            {"id": "3", "ioc": "deadbeef" * 8, "ioc_type": "sha256_hash",
             "malware_printable": "X"},
            {"id": "4", "ioc": "whatever", "ioc_type": "some_future_type"},  # skipped
        ],
    }
    monkeypatch.setattr(tf, "request_json", lambda *a, **k: payload)
    feed = tf.ThreatFoxFeed("FAKEKEY")
    iocs = feed.fetch()
    by_val = {i.value: i for i in iocs}
    assert "1.2.3.4" in by_val                     # :port stripped
    assert by_val["1.2.3.4"].ioc_type == "ip"
    assert by_val["1.2.3.4"].confidence == 75
    assert "evil.example.com" in by_val
    assert ("deadbeef" * 8) in by_val
    assert len(iocs) == 3                           # unknown type skipped


def test_threatfox_requires_key():
    feed = tf.ThreatFoxFeed("")
    try:
        feed.fetch()
        assert False, "expected FeedError"
    except FeedError as e:
        assert "AUTH_KEY" in str(e)


def test_threatfox_query_status_error(monkeypatch):
    monkeypatch.setattr(tf, "request_json", lambda *a, **k: {"query_status": "no_result"})
    try:
        tf.ThreatFoxFeed("K").fetch()
        assert False
    except FeedError as e:
        assert "query_status" in str(e)


def test_urlhaus_emits_url_and_host(monkeypatch):
    payload = {
        "query_status": "ok",
        "urls": [
            {"url": "http://bad.example.com/x.exe", "host": "bad.example.com",
             "threat": "malware_download", "date_added": "2026-12-01 00:00:00",
             "tags": ["exe"], "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"},
            {"url": "http://5.6.7.8/p", "host": "5.6.7.8", "threat": "malware_download"},
        ],
    }
    monkeypatch.setattr(uh, "request_json", lambda *a, **k: payload)
    iocs = uh.URLhausFeed("K").fetch()
    types = sorted({i.ioc_type for i in iocs})
    vals = {i.value for i in iocs}
    assert "url" in types and "domain" in types and "ip" in types
    assert "http://bad.example.com/x.exe" in vals
    assert "bad.example.com" in vals     # host surfaced as its own IOC
    assert "5.6.7.8" in vals


def test_otx_paginates_and_maps(monkeypatch):
    page1 = {
        "results": [
            {"id": "p1", "name": "APT pulse", "tags": ["apt"],
             "indicators": [
                 {"type": "IPv4", "indicator": "9.9.9.9", "created": "2026-12-01"},
                 {"type": "FileHash-MD5", "indicator": "d41d8cd98f00b204e9800998ecf8427e"},
                 {"type": "YARA", "indicator": "rule x"},  # unmapped -> skipped
             ]},
        ],
        "next": None,
    }
    monkeypatch.setattr(otx, "request_json", lambda *a, **k: page1)
    iocs = otx.OTXFeed("K").fetch()
    vals = {i.value for i in iocs}
    assert "9.9.9.9" in vals
    assert "d41d8cd98f00b204e9800998ecf8427e" in vals
    assert len(iocs) == 2       # YARA skipped
    assert all(i.source == "otx" for i in iocs)
