"""GreyNoise module - community API, checks if IP is an internet scanner."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class GreyNoise(BaseModule):
    name = "GreyNoise"
    description = "Check if IP is a known internet scanner (GreyNoise Community)"
    requires_ip = True
    requires_key = "greynoise_api_key"

    async def run(self) -> None:
        ip = self.target.ip
        out.header(f"GreyNoise community lookup for {ip}")

        try:
            resp = await self._get(
                f"https://api.greynoise.io/v3/community/{ip}",
                headers={"key": self._get_key(), "Accept": "application/json"},
            )
            if resp.status_code == 404:
                out.success("IP not observed scanning the internet")
                out.blank_pipe()
                return
            if resp.status_code != 200:
                out.error("GreyNoise", f"HTTP {resp.status_code}: {resp.text[:200]}")
                return

            data = resp.json()
            noise = data.get("noise", False)
            riot = data.get("riot", False)
            classification = data.get("classification", "unknown")
            name = data.get("name", "?")
            link = data.get("link", "")
            last_seen = data.get("last_seen", "?")
            message = data.get("message", "")

            if noise:
                if classification == "malicious":
                    out.warning(f"[red]NOISE - Malicious scanner[/red]: {name}")
                elif classification == "benign":
                    out.info(f"[green]NOISE - Benign scanner[/green]: {name}")
                else:
                    out.info(f"[yellow]NOISE - Unknown scanner[/yellow]: {name}")
            elif riot:
                out.success(f"RIOT - Known good service: {name}")
            else:
                out.success("Not observed as internet noise")

            out.key_value("Classification", classification)
            out.key_value("Last Seen", last_seen)
            if message:
                out.key_value("Message", message)
            if link:
                out.key_value("Details", link)

        except Exception as exc:
            out.error("GreyNoise", str(exc))

        out.blank_pipe()
