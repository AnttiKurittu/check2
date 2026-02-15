"""Google Safe Browsing module - v4 Lookup API (free, key required)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class GoogleSafeBrowsing(BaseModule):
    name = "Google Safe Browsing"
    description = "Check URL against Google Safe Browsing v4"
    requires_domain = True
    requires_key = "google_safe_browsing_key"

    async def run(self) -> None:
        domain = self.target.domain
        key = self._get_key()
        out.header(f"Google Safe Browsing check for {domain}")

        body = {
            "client": {
                "clientId": "check2",
                "clientVersion": "2.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": f"http://{domain}/"},
                    {"url": f"https://{domain}/"},
                ],
            },
        }

        try:
            resp = await self._post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
                json=body,
                headers={"Content-Type": "application/json"},
            )

            if resp.status_code != 200:
                out.error("Google Safe Browsing", f"HTTP {resp.status_code}: {resp.text[:200]}")
                return

            data = resp.json()
            matches = data.get("matches", [])

            if not matches:
                out.success(f"{domain} is [green]clean[/green] according to Google Safe Browsing")
            else:
                out.warning(f"[red]THREAT DETECTED[/red] for {domain}!")
                for m in matches:
                    threat_type = m.get("threatType", "?")
                    platform = m.get("platformType", "?")
                    url = m.get("threat", {}).get("url", "?")
                    out.info(f"  [red]{threat_type}[/red] on {platform}: {url}")

        except Exception as exc:
            out.error("Google Safe Browsing", str(exc))

        out.blank_pipe()
