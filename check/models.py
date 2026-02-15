"""Shared data types used across the application."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


@dataclass
class Target:
    """Represents the lookup target — an IP, a domain, or both."""

    raw: str
    ip: str = ""
    domain: str = ""

    @property
    def has_ip(self) -> bool:
        return self.ip != ""

    @property
    def has_domain(self) -> bool:
        return self.domain != ""

    @property
    def is_private(self) -> bool:
        if not self.has_ip:
            return False
        try:
            return ipaddress.ip_address(self.ip).is_private
        except ValueError:
            return False

    @property
    def ip_reversed(self) -> str:
        """Return reversed octets (for DNSBL queries)."""
        if not self.has_ip:
            return ""
        return ".".join(reversed(self.ip.split(".")))

    @property
    def summary(self) -> str:
        parts = []
        if self.has_ip:
            parts.append(self.ip)
        if self.has_domain:
            parts.append(self.domain)
        return " / ".join(parts)


@dataclass
class ModuleResult:
    """Holds the output of a single module run."""

    module_name: str
    success: bool = True
    error: str = ""
    lines: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
