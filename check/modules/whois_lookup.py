"""WHOIS module - queries WHOIS for both IP and domain."""

from __future__ import annotations

import asyncio

from check.modules.base import BaseModule
from check import output as out

# python-whois is optional; fall back to ipwhois for IP
try:
    import whois as python_whois
except ImportError:
    python_whois = None  # type: ignore[assignment]

try:
    from ipwhois import IPWhois
except ImportError:
    IPWhois = None  # type: ignore[assignment]


class WhoisLookup(BaseModule):
    name = "WHOIS"
    description = "WHOIS lookup for IP and/or domain"

    async def run(self) -> None:
        # Run sequentially so each section's header stays with its data.
        if self.target.has_domain:
            await self._whois_domain()
        if self.target.has_ip:
            await self._whois_ip()

    async def _whois_ip(self) -> None:
        if IPWhois is None:
            out.warning("ipwhois package not installed - skipping IP WHOIS")
            return

        out.header(f"IP WHOIS for {self.target.ip}")

        def _lookup():
            obj = IPWhois(self.target.ip)
            return obj.lookup_rdap(asn_methods=["dns", "whois", "http"])

        try:
            result = await asyncio.to_thread(_lookup)
            fields = [
                ("ASN", f"AS{result.get('asn', '?')} - {result.get('asn_description', '?')}"),
                ("ASN Registry", result.get("asn_registry", "?")),
                ("ASN CIDR", result.get("asn_cidr", "?")),
                ("Network Name", result.get("network", {}).get("name", "?")),
                ("Network CIDR", result.get("network", {}).get("cidr", "?")),
            ]
            for k, v in fields:
                out.key_value(k, str(v))

            # Abuse contact
            objects = result.get("objects", {}) or {}
            for obj_key, obj_val in objects.items():
                contact = obj_val.get("contact") or {}
                emails = contact.get("email") or []
                for role_entry in emails:
                    if not isinstance(role_entry, dict):
                        continue
                    email = role_entry.get("value", "")
                    role = contact.get("role", "") or ""
                    if "abuse" in email.lower() or "abuse" in role.lower():
                        out.key_value("Abuse Contact", f"[bold red]{email}[/bold red]")
        except Exception as exc:
            out.error("WHOIS IP", str(exc))

        out.blank_pipe()

    async def _whois_domain(self) -> None:
        if python_whois is None:
            out.warning("python-whois package not installed - skipping domain WHOIS")
            return

        out.header(f"Domain WHOIS for {self.target.domain}")

        def _lookup():
            return python_whois.whois(self.target.domain)

        try:
            w = await asyncio.to_thread(_lookup)
            fields = [
                ("Registrar", w.registrar),
                ("Created", w.creation_date),
                ("Expires", w.expiration_date),
                ("Updated", w.updated_date),
                ("Name Servers", w.name_servers),
                ("Status", w.status),
                ("DNSSEC", w.dnssec),
                ("Registrant", w.get("org") or w.get("name")),
            ]
            for k, v in fields:
                if v is None:
                    continue
                if isinstance(v, list):
                    v = ", ".join(str(x) for x in v[:5])
                out.key_value(k, str(v))
        except Exception as exc:
            out.error("WHOIS Domain", str(exc))

        out.blank_pipe()
