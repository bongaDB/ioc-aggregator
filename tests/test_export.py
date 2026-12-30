import os
import tempfile

from ioc_aggregator.export import export_csv, export_pfsense, export_pihole, export_plain
from ioc_aggregator.models import IOC
from ioc_aggregator.store import Store


def _seeded_store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    s = Store(path)
    s.upsert_many([
        IOC(ioc_type="ip", value="1.2.3.4", source="otx"),
        IOC(ioc_type="ip", value="1.2.3.4", source="threatfox"),  # dup across source
        IOC(ioc_type="domain", value="evil.com", source="threatfox"),
        IOC(ioc_type="url", value="http://evil.com/x", source="urlhaus"),
    ])
    return s, path


def test_plain_dedups_across_sources():
    s, path = _seeded_store()
    try:
        out = export_plain(s, ["ip"])
        assert out.strip().splitlines() == ["1.2.3.4"]   # one line, not two
    finally:
        s.close(); os.unlink(path)


def test_csv_has_header_and_rows():
    s, path = _seeded_store()
    try:
        out = export_csv(s)
        lines = out.strip().splitlines()
        assert lines[0] == "ioc_type,value"
        assert "ip,1.2.3.4" in lines
        assert "domain,evil.com" in lines
    finally:
        s.close(); os.unlink(path)


def test_pihole_domains_only():
    s, path = _seeded_store()
    try:
        out = export_pihole(s)
        assert "evil.com" in out
        assert "1.2.3.4" not in out      # IPs excluded from pi-hole adlist
        assert out.startswith("#")
    finally:
        s.close(); os.unlink(path)


def test_pfsense_has_ip_and_domain_sections():
    s, path = _seeded_store()
    try:
        out = export_pfsense(s)
        assert "1.2.3.4" in out
        assert "evil.com" in out
        assert "IPs" in out and "Domains" in out
    finally:
        s.close(); os.unlink(path)
