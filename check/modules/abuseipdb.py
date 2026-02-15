"""AbuseIPDB module - checks IP reputation (free tier: 1000 req/day)."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class AbuseIPDB(BaseModule):
    name = "AbuseIPDB"
    description = "Check IP abuse reports on AbuseIPDB"
    requires_ip = True
    requires_key = "abuseipdb_api_key"

    async def run(self) -> None:
        ip = self.target.ip
        out.header(f"AbuseIPDB report for {ip}")

        try:
            resp = await self._get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""},
                headers={"Key": self._get_key(), "Accept": "application/json"},
            )
            if resp.status_code != 200:
                out.error("AbuseIPDB", f"HTTP {resp.status_code}: {resp.text[:200]}")
                return

            data = resp.json().get("data", {})
            score = data.get("abuseConfidenceScore", 0)
            total_reports = data.get("totalReports", 0)
            usage_type = data.get("usageType", "?")
            isp = data.get("isp", "?")
            domain_name = data.get("domain", "?")
            is_tor = data.get("isTor", False)
            is_whitelisted = data.get("isWhitelisted", False)

            if score >= 75:
                out.warning(f"Abuse confidence: [bold red]{score}%[/bold red]")
            elif score >= 25:
                out.warning(f"Abuse confidence: [yellow]{score}%[/yellow]")
            else:
                out.success(f"Abuse confidence: [green]{score}%[/green]")

            out.key_value("Total Reports", str(total_reports))
            out.key_value("ISP", isp)
            out.key_value("Usage Type", usage_type)
            out.key_value("Domain", domain_name)

            flags = []
            if is_tor:
                flags.append("[red]Tor Exit Node[/red]")
            if is_whitelisted:
                flags.append("[green]Whitelisted[/green]")
            if flags:
                out.key_value("Flags", " | ".join(flags))

            # Show recent reports
            reports = data.get("reports", [])
            if reports:
                out.info(f"Recent reports (showing up to 5 of {total_reports}):")
                for r in reports[:5]:
                    cats = ", ".join(str(c) for c in r.get("categories", []))
                    out.info(f"  [{r.get('reportedAt', '?')}] categories: {cats} - {r.get('comment', '')[:80]}")

        except Exception as exc:
            out.error("AbuseIPDB", str(exc))

        out.blank_pipe()
