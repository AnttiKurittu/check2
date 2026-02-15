"""Shodan module - queries host information (free tier: limited)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class ShodanLookup(BaseModule):
    name = "Shodan"
    description = "Query Shodan for open ports and services"
    requires_ip = True
    requires_key = "shodan_api_key"

    async def run(self) -> None:
        ip = self.target.ip
        out.header(f"Shodan host info for {ip}")

        try:
            resp = await self._get(
                f"https://api.shodan.io/shodan/host/{ip}",
                params={"key": self._get_key(), "minify": "true"},
            )
            if resp.status_code == 404:
                out.info("Host not found in Shodan")
                return
            if resp.status_code != 200:
                out.error("Shodan", f"HTTP {resp.status_code}: {resp.text[:200]}")
                return

            data = resp.json()
            out.key_value("Org", data.get("org", "?"))
            out.key_value("ISP", data.get("isp", "?"))
            out.key_value("OS", data.get("os") or "Unknown")
            out.key_value("Country", data.get("country_name", "?"))

            ports = data.get("ports", [])
            if ports:
                out.key_value("Open Ports", ", ".join(str(p) for p in sorted(ports)))

            vulns = data.get("vulns", [])
            if vulns:
                out.warning(f"Known vulnerabilities: [red]{len(vulns)}[/red]")
                for v in vulns[:15]:
                    out.info(f"  [red]{v}[/red]")
                if len(vulns) > 15:
                    out.info(f"  ... and {len(vulns) - 15} more")

            tags = data.get("tags", [])
            if tags:
                out.key_value("Tags", ", ".join(tags))

            hostnames = data.get("hostnames", [])
            if hostnames:
                out.key_value("Hostnames", ", ".join(hostnames[:10]))

        except Exception as exc:
            out.error("Shodan", str(exc))

        out.blank_pipe()
