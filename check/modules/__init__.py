"""Checker modules - each module queries a single intelligence source."""

from .dns_resolve import DNSResolve
from .geoip import GeoIP
from .ping import Ping
from .whois_lookup import WhoisLookup
from .port_scan import PortScan
from .http_headers import HTTPHeaders
from .ssl_cert import SSLCert
from .security_headers import SecurityHeaders
from .cert_transparency import CertTransparency
from .infra_detect import InfraDetect
from .dns_blacklists import DNSBlacklists
from .virustotal import VirusTotal
from .passive_dns import PassiveDNS
from .abuseipdb import AbuseIPDB
from .shodan_lookup import ShodanLookup
from .greynoise import GreyNoise
from .alienvault_otx import AlienVaultOTX
from .urlhaus import URLhaus
from .urlscan import URLScan
from .threatfox import ThreatFox
from .safe_browsing import GoogleSafeBrowsing
from .email_security import EmailSecurity

ALL_MODULES = [
    DNSResolve,
    EmailSecurity,
    GeoIP,
    Ping,
    WhoisLookup,
    PortScan,
    HTTPHeaders,
    SSLCert,
    SecurityHeaders,
    InfraDetect,
    CertTransparency,
    DNSBlacklists,
    VirusTotal,
    PassiveDNS,
    AbuseIPDB,
    ShodanLookup,
    GreyNoise,
    AlienVaultOTX,
    URLhaus,
    URLScan,
    ThreatFox,
    GoogleSafeBrowsing,
]

__all__ = ["ALL_MODULES"]
