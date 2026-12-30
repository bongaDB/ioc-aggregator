from ioc_aggregator.models import classify
from ioc_aggregator.normalize import make_ioc, normalize_value, refang


def test_classify_types():
    assert classify("1.2.3.4") == "ip"
    assert classify("evil.example.com") == "domain"
    assert classify("http://evil.example.com/a") == "url"
    assert classify("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert classify("a" * 40) == "sha1"
    assert classify("b" * 64) == "sha256"
    assert classify("not an ioc !!") is None
    assert classify("999.999.999.999") is None  # invalid octets


def test_refang():
    assert refang("1[.]2[.]3[.]4") == "1.2.3.4"
    assert refang("hxxp://evil[.]com") == "http://evil.com"
    assert refang("evil(.)com") == "evil.com"


def test_normalize_domain():
    assert normalize_value("domain", "EVIL.COM.") == "evil.com"
    assert normalize_value("domain", "*.evil.com") == "evil.com"
    assert normalize_value("domain", "  Evil.Example.COM ") == "evil.example.com"


def test_normalize_hash_lowercased():
    h = "D41D8CD98F00B204E9800998ECF8427E"
    assert normalize_value("md5", h) == h.lower()


def test_normalize_url_canonicalization():
    # scheme+host lowercased, bare root slash dropped, fragment removed
    assert normalize_value("url", "HTTP://Evil.COM/") == "http://evil.com"
    assert normalize_value("url", "http://evil.com/Path?a=1#frag") == "http://evil.com/Path?a=1"
    assert normalize_value("url", "not a url") is None


def test_make_ioc_autodetect_and_refang():
    ioc = make_ioc("1[.]2[.]3[.]4", source="test")
    assert ioc is not None
    assert ioc.ioc_type == "ip"
    assert ioc.value == "1.2.3.4"


def test_make_ioc_rejects_garbage():
    assert make_ioc("", source="test") is None
    assert make_ioc("!!!", source="test") is None
