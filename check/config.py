"""Configuration management — loads API keys from .env file."""

from __future__ import annotations

import os
from pathlib import Path
from dataclasses import dataclass

# Optional: load a .env file if python-dotenv is installed
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None  # type: ignore[assignment]

ENV_FILE = Path.cwd() / ".env"
ENV_EXAMPLE = Path(__file__).resolve().parent.parent / ".env.example"


@dataclass
class Settings:
    """All configuration values, sourced from environment variables."""

    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    shodan_api_key: str = ""
    google_safe_browsing_key: str = ""
    greynoise_api_key: str = ""
    alienvault_otx_key: str = ""
    abusech_auth_key: str = ""
    urlscan_api_key: str = ""
    request_timeout: int = 10

    @classmethod
    def load(cls) -> "Settings":
        if load_dotenv is not None and ENV_FILE.exists():
            load_dotenv(ENV_FILE)

        return cls(
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", ""),
            abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", ""),
            shodan_api_key=os.getenv("SHODAN_API_KEY", ""),
            google_safe_browsing_key=os.getenv("GOOGLE_SAFE_BROWSING_KEY", ""),
            greynoise_api_key=os.getenv("GREYNOISE_API_KEY", ""),
            alienvault_otx_key=os.getenv("ALIENVAULT_OTX_KEY", ""),
            abusech_auth_key=os.getenv("ABUSECH_AUTH_KEY", ""),
            urlscan_api_key=os.getenv("URLSCAN_API_KEY", ""),
            request_timeout=int(os.getenv("REQUEST_TIMEOUT", "10")),
        )

    def available_keys(self) -> dict[str, bool]:
        """Return a mapping of service name → whether a key is configured."""
        return {
            "VirusTotal": bool(self.virustotal_api_key),
            "AbuseIPDB": bool(self.abuseipdb_api_key),
            "Shodan": bool(self.shodan_api_key),
            "Google Safe Browsing": bool(self.google_safe_browsing_key),
            "GreyNoise": bool(self.greynoise_api_key),
            "AlienVault OTX": bool(self.alienvault_otx_key),
            "abuse.ch": bool(self.abusech_auth_key),
            "urlscan.io": bool(self.urlscan_api_key),
        }
