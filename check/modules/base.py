"""Abstract base class that every checker module extends."""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

import httpx

from check.config import Settings
from check.models import Target
from check import output as out


class BaseModule(ABC):
    """Every module must declare metadata and implement `run`."""

    # ── Subclass must set these ────────────────────────────────────────────
    name: str = "Unnamed"
    description: str = ""
    requires_ip: bool = False
    requires_domain: bool = False
    requires_key: str | None = None  # Settings field name, e.g. "virustotal_api_key"

    def __init__(self, target: Target, settings: Settings) -> None:
        self.target = target
        self.settings = settings

    # ── Helpers available to all modules ───────────────────────────────────

    def _get_key(self) -> str:
        """Return the API key for this module (empty string if not set)."""
        if self.requires_key:
            return getattr(self.settings, self.requires_key, "")
        return ""

    def can_run(self) -> tuple[bool, str]:
        """Check whether the module's prerequisites are met."""
        if self.requires_ip and not self.target.has_ip:
            return False, "no IP address"
        if self.requires_domain and not self.target.has_domain:
            return False, "no domain"
        if self.requires_key and not self._get_key():
            return False, f"no API key ({self.requires_key})"
        return True, ""

    async def _get(self, url: str, *, params: dict | None = None,
                   headers: dict | None = None) -> httpx.Response:
        """Convenience async GET with timeout."""
        async with httpx.AsyncClient(timeout=self.settings.request_timeout) as client:
            return await client.get(url, params=params, headers=headers)

    async def _post(self, url: str, *, json: dict | None = None,
                    data: dict | None = None,
                    headers: dict | None = None) -> httpx.Response:
        async with httpx.AsyncClient(timeout=self.settings.request_timeout) as client:
            return await client.post(url, json=json, data=data, headers=headers)

    async def _dns_query(self, qname: str, rdtype: str = "A") -> list[str]:
        """Run a DNS query in a thread (dnspython is synchronous)."""
        import dns.resolver
        def _resolve():
            try:
                answers = dns.resolver.resolve(qname, rdtype)
                return [str(r) for r in answers]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers, dns.exception.Timeout):
                return []
        return await asyncio.to_thread(_resolve)

    # ── Abstract entry point ──────────────────────────────────────────────

    @abstractmethod
    async def run(self) -> None:
        """Execute the module's logic. Use `out.*` helpers to print output."""
        ...
