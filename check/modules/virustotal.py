"""VirusTotal module - queries the v3 API for IP and domain reports."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class VirusTotal(BaseModule):
    name = "VirusTotal"
    description = "Query VirusTotal v3 API for threat detections"
    requires_key = "virustotal_api_key"

    async def run(self) -> None:
        key = self._get_key()
        headers = {"x-apikey": key}

        if self.target.has_ip:
            await self._check_ip(headers)
        if self.target.has_domain:
            await self._check_domain(headers)

    async def _check_ip(self, headers: dict) -> None:
        ip = self.target.ip
        out.header(f"VirusTotal - IP report for {ip}")

        try:
            resp = await self._get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers=headers,
            )
            if resp.status_code == 404:
                out.info("IP not found in VirusTotal dataset")
                return
            if resp.status_code != 200:
                out.error("VirusTotal", f"HTTP {resp.status_code}: {resp.text[:200]}")
                return

            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            mal = stats.get("malicious", 0)
            sus = stats.get("suspicious", 0)
            total = sum(stats.values())

            if mal or sus:
                out.warning(f"Detections: [red]{mal} malicious[/red], [yellow]{sus} suspicious[/yellow] / {total} engines")
            else:
                out.success(f"Clean: 0 detections / {total} engines")

            out.key_value("Owner", data.get("as_owner", "?"))
            out.key_value("ASN", str(data.get("asn", "?")))
            out.key_value("Country", data.get("country", "?"))
            out.key_value("Reputation", str(data.get("reputation", "?")))

        except Exception as exc:
            out.error("VirusTotal IP", str(exc))

        out.blank_pipe()

    async def _check_domain(self, headers: dict) -> None:
        domain = self.target.domain
        out.header(f"VirusTotal - domain report for {domain}")

        try:
            resp = await self._get(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                headers=headers,
            )
            if resp.status_code == 404:
                out.info("Domain not found in VirusTotal dataset")
                return
            if resp.status_code != 200:
                out.error("VirusTotal", f"HTTP {resp.status_code}: {resp.text[:200]}")
                return

            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            mal = stats.get("malicious", 0)
            sus = stats.get("suspicious", 0)
            total = sum(stats.values())

            if mal or sus:
                out.warning(f"Detections: [red]{mal} malicious[/red], [yellow]{sus} suspicious[/yellow] / {total} engines")
            else:
                out.success(f"Clean: 0 detections / {total} engines")

            out.key_value("Reputation", str(data.get("reputation", "?")))
            out.key_value("Registrar", data.get("registrar", "?"))
            out.key_value("Creation Date", str(data.get("creation_date", "?")))

            # Last DNS records
            dns_records = data.get("last_dns_records", [])
            if dns_records:
                out.info("Recent DNS records:")
                for rec in dns_records[:8]:
                    out.info(f"  {rec.get('type', '?'):>5}  {rec.get('value', '?')}")

            # Categories
            cats = data.get("categories", {})
            if cats:
                unique = set(cats.values())
                out.key_value("Categories", ", ".join(unique))

        except Exception as exc:
            out.error("VirusTotal Domain", str(exc))

        out.blank_pipe()
