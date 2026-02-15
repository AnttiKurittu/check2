"""DNS Blacklist module - checks IP against multiple DNSBL services."""

from __future__ import annotations

import asyncio

from check.modules.base import BaseModule
from check import output as out

DNSBL_SERVICES = [
    "zen.spamhaus.org",
    "cbl.abuseat.org",
    "dnsbl.sorbs.net",
    "bl.spamcop.net",
    "xbl.spamhaus.org",
    "pbl.spamhaus.org",
    "dnsbl-1.uceprotect.net",
    "dnsbl-2.uceprotect.net",
    "dnsbl-3.uceprotect.net",
    "db.wpbl.info",
    "ix.dnsbl.manitu.net",
    "dnsbl.inps.de",
    "b.barracudacentral.org",
    "bl.mailspike.net",
]


class DNSBlacklists(BaseModule):
    name = "DNS Blacklists"
    description = "Check IP against DNS-based blacklists"
    requires_ip = True

    async def run(self) -> None:
        ip_rev = self.target.ip_reversed
        out.header(f"Checking {len(DNSBL_SERVICES)} DNS blacklists for {self.target.ip}")

        sem = asyncio.Semaphore(10)
        listed: list[str] = []
        clean: list[str] = []

        async def _check(bl: str) -> None:
            async with sem:
                qname = f"{ip_rev}.{bl}"
                results = await self._dns_query(qname, "A")
                if results:
                    listed.append(bl)
                else:
                    clean.append(bl)

        await asyncio.gather(*[_check(bl) for bl in DNSBL_SERVICES])

        if listed:
            out.warning(f"Listed on {len(listed)} blacklist(s):")
            for bl in sorted(listed):
                out.info(f"  [red]LISTED[/red]  {bl}")
        else:
            out.success(f"Not listed on any of {len(DNSBL_SERVICES)} blacklists")

        out.info(f"[dim]Clean on {len(clean)} list(s)[/dim]")
        out.blank_pipe()
