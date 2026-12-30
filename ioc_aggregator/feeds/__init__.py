"""Feed adapters. Each returns a list[IOC] from a public threat-intel API."""
from .threatfox import ThreatFoxFeed
from .urlhaus import URLhausFeed
from .otx import OTXFeed

ALL_FEEDS = {
    "threatfox": ThreatFoxFeed,
    "urlhaus": URLhausFeed,
    "otx": OTXFeed,
}
