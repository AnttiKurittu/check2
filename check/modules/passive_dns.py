"""Passive DNS module - queries VirusTotal for historical DNS resolutions."""

from __future__ import annotations

from datetime import datetime, timezone

from check.modules.base import BaseModule
from check import output as out


class PassiveDNS(BaseModule):
    name = "Passive DNS"
    description = "Historical DNS resolutions via VirusTotal"
    requires_key = "virustotal_api_key"

    async def run(self) -> None:
        key = self._get_key()
        headers = {"x-apikey": key}

        # Run both directions sequentially so output stays grouped.
        if self.target.has_ip:
            await self._ip_resolutions(headers)
        if self.target.has_domain:
            await self._domain_resolutions(headers)

    # ── IP -> domains (what domains pointed to this IP?) ─────────────────

    async def _ip_resolutions(self, headers: dict) -> None:
        ip = self.target.ip
        out.header(f"Passive DNS - domains resolving to {ip}")

        try:
            resp = await self._get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}/resolutions",
                params={"limit": "40"},
                headers=headers,
            )
        except Exception as exc:
            out.error("Passive DNS", f"IP lookup failed: {exc}")
            out.blank_pipe()
            return

        if resp.status_code == 404:
            out.info("No passive DNS data for this IP")
            out.blank_pipe()
            return
        if resp.status_code != 200:
            out.error("Passive DNS", f"VT returned HTTP {resp.status_code}")
            out.blank_pipe()
            return

        data = resp.json()
        entries = data.get("data", [])

        if not entries:
            out.info("No domains found resolving to this IP")
            out.blank_pipe()
            return

        # Parse and sort by date descending
        resolutions = []
        for entry in entries:
            attrs = entry.get("attributes", {})
            hostname = attrs.get("host_name", "?")
            ts = attrs.get("date")
            date_str = _format_ts(ts)
            host_stats = attrs.get("host_name_last_analysis_stats", {})
            mal = host_stats.get("malicious", 0)
            sus = host_stats.get("suspicious", 0)
            resolutions.append((hostname, date_str, ts or 0, mal, sus))

        resolutions.sort(key=lambda r: r[2], reverse=True)

        # Count flagged domains
        flagged = sum(1 for _, _, _, m, s in resolutions if m or s)
        total = len(resolutions)

        out.info(
            f"Found [bold]{total}[/bold] domain(s) "
            f"(showing most recent, up to 40)"
        )
        if flagged:
            out.warning(f"[red]{flagged}[/red] domain(s) with detections")
        out.blank_pipe()

        for hostname, date_str, _, mal, sus in resolutions:
            if mal or sus:
                flags = []
                if mal:
                    flags.append(f"[red]{mal} mal[/red]")
                if sus:
                    flags.append(f"[yellow]{sus} sus[/yellow]")
                flag_str = f"  ({', '.join(flags)})"
                out.info(f"  [dim]{date_str}[/dim]  [bold]{hostname}[/bold]{flag_str}")
            else:
                out.info(f"  [dim]{date_str}[/dim]  {hostname}")

        out.blank_pipe()

    # ── Domain -> IPs (what IPs has this domain pointed to?) ─────────────

    async def _domain_resolutions(self, headers: dict) -> None:
        domain = self.target.domain
        out.header(f"Passive DNS - IP history for {domain}")

        try:
            resp = await self._get(
                f"https://www.virustotal.com/api/v3/domains/{domain}/resolutions",
                params={"limit": "40"},
                headers=headers,
            )
        except Exception as exc:
            out.error("Passive DNS", f"Domain lookup failed: {exc}")
            out.blank_pipe()
            return

        if resp.status_code == 404:
            out.info("No passive DNS data for this domain")
            out.blank_pipe()
            return
        if resp.status_code != 200:
            out.error("Passive DNS", f"VT returned HTTP {resp.status_code}")
            out.blank_pipe()
            return

        data = resp.json()
        entries = data.get("data", [])

        if not entries:
            out.info("No IP resolutions found for this domain")
            out.blank_pipe()
            return

        # Parse and sort by date descending
        resolutions = []
        for entry in entries:
            attrs = entry.get("attributes", {})
            ip_addr = attrs.get("ip_address", "?")
            ts = attrs.get("date")
            date_str = _format_ts(ts)
            ip_stats = attrs.get("ip_address_last_analysis_stats", {})
            mal = ip_stats.get("malicious", 0)
            sus = ip_stats.get("suspicious", 0)
            resolver = attrs.get("resolver", "")
            resolutions.append((ip_addr, date_str, ts or 0, mal, sus, resolver))

        resolutions.sort(key=lambda r: r[2], reverse=True)

        # Count unique IPs and flagged
        unique_ips = len({r[0] for r in resolutions})
        flagged = sum(1 for _, _, _, m, s, _ in resolutions if m or s)

        out.info(
            f"Found [bold]{len(resolutions)}[/bold] resolution(s), "
            f"[bold]{unique_ips}[/bold] unique IP(s)"
        )
        if flagged:
            out.warning(f"[red]{flagged}[/red] IP(s) with detections")
        out.blank_pipe()

        # Show changes over time, highlighting IP transitions
        prev_ip = None
        for ip_addr, date_str, _, mal, sus, resolver in resolutions:
            # Mark IP changes
            changed = prev_ip is not None and ip_addr != prev_ip
            prefix = "[yellow]->[/yellow] " if changed else "   "

            if mal or sus:
                flags = []
                if mal:
                    flags.append(f"[red]{mal} mal[/red]")
                if sus:
                    flags.append(f"[yellow]{sus} sus[/yellow]")
                flag_str = f"  ({', '.join(flags)})"
                out.info(f"  {prefix}[dim]{date_str}[/dim]  [bold]{ip_addr}[/bold]{flag_str}")
            else:
                out.info(f"  {prefix}[dim]{date_str}[/dim]  {ip_addr}")

            prev_ip = ip_addr

        # Summary observations
        if unique_ips == 1:
            out.blank_pipe()
            out.info(f"  [dim]Domain has consistently resolved to {resolutions[0][0]}[/dim]")
        elif unique_ips > 5:
            out.blank_pipe()
            out.info(
                f"  [yellow]{unique_ips} different IPs[/yellow] - "
                "could indicate CDN, load balancing, or infrastructure changes"
            )

        out.blank_pipe()


def _format_ts(ts: int | None) -> str:
    """Format a Unix timestamp to a readable date string."""
    if not ts:
        return "unknown    "
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d")
    except (OSError, ValueError):
        return "unknown    "
