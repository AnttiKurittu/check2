"""DNS resolution module - resolves A, AAAA, MX, NS, TXT records."""

from __future__ import annotations

import asyncio
import socket

import dns.resolver

from check.modules.base import BaseModule
from check import output as out


class DNSResolve(BaseModule):
    name = "DNS Resolve"
    description = "Resolve DNS records for the target"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"DNS records for {domain}")

        record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
        tasks = [self._dns_query(domain, rt) for rt in record_types]
        results = await asyncio.gather(*tasks)

        any_found = False
        for rtype, records in zip(record_types, results):
            if records:
                any_found = True
                for r in records:
                    out.info(f"[bold]{rtype:>5}[/bold]  {r}")

        if not any_found:
            out.warning("No DNS records found")

        # Reverse DNS for the IP
        if self.target.has_ip:
            try:
                fqdn = await asyncio.to_thread(socket.getfqdn, self.target.ip)
                if fqdn and fqdn != self.target.ip:
                    out.info(f"[bold]  PTR[/bold]  {fqdn}")
            except Exception:
                pass

        out.blank_pipe()
