"""URLhaus module - abuse.ch malware URL database (free, no key)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class URLhaus(BaseModule):
    name = "URLhaus"
    description = "Check abuse.ch URLhaus for malware URLs"
    requires_key = "abusech_auth_key"

    async def run(self) -> None:
        if self.target.has_ip:
            await self._check_host(self.target.ip)
        if self.target.has_domain:
            await self._check_host(self.target.domain)

    async def _check_host(self, value: str) -> None:
        out.header(f"URLhaus lookup for {value}")

        try:
            resp = await self._post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": value},
                headers={"Auth-Key": self._get_key()},
            )
            if resp.status_code != 200:
                out.error("URLhaus", f"HTTP {resp.status_code}")
                return

            data = resp.json()
            status = data.get("query_status", "")

            if status == "no_results":
                out.success(f"{value} not found in URLhaus")
                out.blank_pipe()
                return

            url_count = data.get("url_count", 0) or data.get("urls_online", 0)
            urls_online = data.get("urls_online", 0)
            blacklists = data.get("blacklists", {})

            if urls_online > 0:
                out.warning(f"[red]{urls_online} active malware URL(s)[/red] associated with host")
            else:
                out.info(f"{url_count} historical URL(s), none currently active")

            if blacklists:
                bl_entries = []
                for bl_name, bl_status in blacklists.items():
                    if bl_status and bl_status != "not listed":
                        bl_entries.append(f"{bl_name}: [red]{bl_status}[/red]")
                    else:
                        bl_entries.append(f"{bl_name}: [green]clean[/green]")
                if bl_entries:
                    out.key_value("Blacklists", " | ".join(bl_entries))

            # Show recent URLs
            urls = data.get("urls", [])
            if urls:
                out.info(f"Recent URLs (showing up to 5 of {len(urls)}):")
                for u in urls[:5]:
                    status_text = u.get("url_status", "?")
                    threat = u.get("threat", "?")
                    color = "red" if status_text == "online" else "dim"
                    defanged = u.get("url", "?").replace("http", "hxxp")
                    out.info(f"  [{color}]{status_text}[/{color}] {threat}: {defanged[:100]}")

        except Exception as exc:
            out.error("URLhaus", str(exc))

        out.blank_pipe()
