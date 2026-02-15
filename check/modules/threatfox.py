"""ThreatFox module - abuse.ch IOC database (free, key required)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class ThreatFox(BaseModule):
    name = "ThreatFox"
    description = "Check abuse.ch ThreatFox IOC database"
    requires_key = "abusech_auth_key"

    async def run(self) -> None:
        targets = []
        if self.target.has_ip:
            targets.append(self.target.ip)
        if self.target.has_domain:
            targets.append(self.target.domain)

        if not targets:
            return

        for search_term in targets:
            await self._search(search_term)

    async def _search(self, term: str) -> None:
        out.header(f"ThreatFox IOC search for {term}")

        try:
            resp = await self._post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_ioc", "search_term": term},
                headers={"Auth-Key": self._get_key()},
            )
            if resp.status_code != 200:
                out.error("ThreatFox", f"HTTP {resp.status_code}")
                return

            data = resp.json()
            status = data.get("query_status", "")

            if status == "no_result":
                out.success(f"{term} not found in ThreatFox IOC database")
                out.blank_pipe()
                return

            iocs = data.get("data", [])
            if not iocs:
                out.success(f"{term} not found in ThreatFox IOC database")
                out.blank_pipe()
                return

            out.warning(f"Found [red]{len(iocs)}[/red] IOC(s) in ThreatFox")

            for ioc in iocs[:5]:
                out.info(f"  [bold]{ioc.get('threat_type', '?')}[/bold] - {ioc.get('malware_printable', '?')}")
                out.info(f"    Confidence: {ioc.get('confidence_level', '?')}%  "
                         f"First seen: {ioc.get('first_seen', '?')}")
                tags = ioc.get("tags", [])
                if tags:
                    out.info(f"    Tags: {', '.join(tags[:8])}")

            if len(iocs) > 5:
                out.info(f"  ... and {len(iocs) - 5} more IOCs")

        except Exception as exc:
            out.error("ThreatFox", str(exc))

        out.blank_pipe()
