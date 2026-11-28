from app.collectors.asn_collector import AsnCollector
from app.collectors.axfr_collector import AxfrCollector
from app.collectors.base import BaseCollector
from app.collectors.certspotter_collector import CertSpotterCollector
from app.collectors.crtsh_collector import CrtshCollector
from app.collectors.dns_bruteforce_collector import DnsBruteforceCollector
from app.collectors.dns_collector import DnsCollector
from app.collectors.email_collector import EmailCollector
from app.collectors.hackertarget_collector import HackerTargetCollector
from app.collectors.http_collector import HttpCollector
from app.collectors.internetdb_collector import InternetDbCollector
from app.collectors.otx_collector import OtxCollector
from app.collectors.permutation_collector import PermutationCollector
from app.collectors.rdap_collector import RdapCollector
from app.collectors.subdomain_dns_collector import SubdomainDnsCollector
from app.collectors.subfinder_collector import SubfinderCollector
from app.collectors.takeover_analyzer import TakeoverAnalyzer
from app.collectors.targets_collector import TargetsCollector
from app.collectors.tech_analyzer import TechAnalyzer
from app.collectors.tls_collector import TlsCollector
from app.collectors.wayback_collector import WaybackCollector
from app.collectors.wildcard_probe import WildcardProbe
from app.core.config import get_settings


def build_collectors() -> list[BaseCollector]:
    """Every collector the investigation runner executes.

    The Tier 2 ones are only part of scans that asked for Tier 2 (`for_tier`), and even
    there they run only with a grant (`core.tiers.ensure_collector_allowed`)."""
    tls = TlsCollector()
    http = HttpCollector()
    return [
        RdapCollector(),
        DnsCollector(),
        EmailCollector(),
        CrtshCollector(),
        CertSpotterCollector(get_settings().certspotter_api_key),
        WaybackCollector(),
        OtxCollector(get_settings().otx_api_key),
        HackerTargetCollector(),
        SubfinderCollector(),
        DnsBruteforceCollector(),
        AxfrCollector(),
        PermutationCollector(),
        SubdomainDnsCollector(),
        TargetsCollector(),
        # After `targets`: its `contact` of a name it gave up on must win when merged.
        WildcardProbe(tls, http),
        tls,
        http,
        TechAnalyzer(),
        InternetDbCollector(),
        AsnCollector(),
        TakeoverAnalyzer(),
    ]


def for_tier(collectors: list[BaseCollector], allowed_tier: int) -> list[BaseCollector]:
    """The collectors a scan with `allowed_tier` lists and runs."""
    return [c for c in collectors if c.tier <= max(allowed_tier, 1)]
