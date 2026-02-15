"""AlienVault OTX module - open threat intelligence (free, key required)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class AlienVaultOTX(BaseModule):
    name = "AlienVault OTX"
    description = "Query AlienVault Open Threat Exchange for threat pulses"
    requires_key = "alienvault_otx_key"

    async def run(self) -> None:
        headers = {"X-OTX-API-KEY": self._get_key(), "Accept": "application/json"}

        if self.target.has_ip:
            await self._check_ip(headers)
        if self.target.has_domain:
            await self._check_domain(headers)

    async def _check_ip(self, headers: dict) -> None:
        ip = self.target.ip
        out.header(f"AlienVault OTX - IP reputation for {ip}")

        try:
            resp = await self._get(
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                headers=headers,
            )
            if resp.status_code != 200:
                out.error("AlienVault OTX", f"HTTP {resp.status_code}")
                return

            data = resp.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)
            reputation = data.get("reputation", 0)

            if pulse_count > 0:
                out.warning(f"Found in [red]{pulse_count}[/red] threat pulse(s)")
            else:
                out.success("Not found in any threat pulses")

            if reputation:
                out.key_value("Reputation Score", str(reputation))

            # Show pulse names
            pulses = data.get("pulse_info", {}).get("pulses", [])
            if pulses:
                out.info("Recent pulses:")
                for p in pulses[:5]:
                    tags = ", ".join(p.get("tags", [])[:5])
                    out.info(f"  [bold]{p.get('name', '?')}[/bold] ({p.get('created', '?')[:10]})")
                    if tags:
                        out.info(f"    Tags: {tags}")
                if pulse_count > 5:
                    out.info(f"  ... and {pulse_count - 5} more")

        except Exception as exc:
            out.error("AlienVault OTX IP", str(exc))

        out.blank_pipe()

    async def _check_domain(self, headers: dict) -> None:
        domain = self.target.domain
        out.header(f"AlienVault OTX - domain reputation for {domain}")

        try:
            resp = await self._get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
                headers=headers,
            )
            if resp.status_code != 200:
                out.error("AlienVault OTX", f"HTTP {resp.status_code}")
                return

            data = resp.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)

            if pulse_count > 0:
                out.warning(f"Found in [red]{pulse_count}[/red] threat pulse(s)")
                pulses = data.get("pulse_info", {}).get("pulses", [])
                for p in pulses[:5]:
                    out.info(f"  [bold]{p.get('name', '?')}[/bold] ({p.get('created', '?')[:10]})")
            else:
                out.success("Not found in any threat pulses")

            # Alexa rank if available
            alexa = data.get("alexa")
            if alexa:
                out.key_value("Alexa Rank", str(alexa))

            whois_info = data.get("whois")
            if whois_info:
                out.key_value("Registrant", whois_info[:80] if isinstance(whois_info, str) else "available")

        except Exception as exc:
            out.error("AlienVault OTX Domain", str(exc))

        out.blank_pipe()
