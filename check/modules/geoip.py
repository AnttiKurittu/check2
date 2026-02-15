"""GeoIP module - uses ip-api.com (free, no key required)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class GeoIP(BaseModule):
    name = "GeoIP"
    description = "Geolocate IP address via ip-api.com"
    requires_ip = True

    async def run(self) -> None:
        out.header(f"GeoIP lookup for {self.target.ip}")

        resp = await self._get(
            f"http://ip-api.com/json/{self.target.ip}",
            params={"fields": "status,message,country,regionName,city,zip,lat,lon,"
                    "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"},
        )
        data = resp.json()

        if data.get("status") != "success":
            out.warning(f"Lookup failed: {data.get('message', 'unknown error')}")
            return

        rows = [
            ("Location", f"{data.get('city', '?')}, {data.get('regionName', '?')}, {data.get('country', '?')}"),
            ("Coordinates", f"{data.get('lat')}, {data.get('lon')}"),
            ("Timezone", data.get("timezone", "?")),
            ("ISP", data.get("isp", "?")),
            ("Org", data.get("org", "?")),
            ("AS", f"{data.get('as', '?')} ({data.get('asname', '?')})"),
            ("Reverse DNS", data.get("reverse", "-")),
        ]
        for key, val in rows:
            out.key_value(key, str(val))

        flags = []
        if data.get("proxy"):
            flags.append("[yellow]Proxy/VPN[/yellow]")
        if data.get("hosting"):
            flags.append("[yellow]Hosting/DC[/yellow]")
        if data.get("mobile"):
            flags.append("Mobile")
        if flags:
            out.key_value("Flags", " | ".join(flags))

        # Store coordinates for potential map link
        self.target.extra = {
            "lat": data.get("lat"),
            "lon": data.get("lon"),
        }
        out.blank_pipe()
