"""urlscan.io module - searches for existing scans and extracts key intel."""

from __future__ import annotations

from check.modules.base import BaseModule
from check import output as out


class URLScan(BaseModule):
    name = "urlscan.io"
    description = "Search urlscan.io for existing scan results"
    requires_domain = True
    # API key is optional - works without one but with lower rate limits

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"urlscan.io results for {domain}")

        # Search for recent scans of this domain
        api_key = getattr(self.settings, "urlscan_api_key", "")
        headers = {}
        if api_key:
            headers["API-Key"] = api_key

        try:
            resp = await self._get(
                "https://urlscan.io/api/v1/search/",
                params={"q": f"page.domain:{domain}", "size": "10"},
                headers=headers,
            )
        except Exception as exc:
            out.error("urlscan.io", f"Search failed: {exc}")
            out.blank_pipe()
            return

        if resp.status_code == 429:
            out.warning("Rate limited by urlscan.io - try again later")
            out.blank_pipe()
            return

        if resp.status_code != 200:
            out.warning(f"urlscan.io returned status {resp.status_code}")
            out.blank_pipe()
            return

        data = resp.json()
        results = data.get("results", [])

        if not results:
            out.info(f"No existing scans found for [bold]{domain}[/bold]")
            out.info("[dim]The domain has not been scanned on urlscan.io yet[/dim]")
            out.blank_pipe()
            return

        out.info(f"Found [bold]{data.get('total', len(results))}[/bold] scan(s)")
        out.blank_pipe()

        # Use the most recent scan for detailed results
        latest = results[0]
        scan_uuid = latest.get("_id", "")
        task = latest.get("task", {})
        page = latest.get("page", {})
        stats = latest.get("stats", {})
        verdicts = latest.get("verdicts", {})

        # ── Scan info ────────────────────────────────────────────────────
        scan_time = task.get("time", "?")
        scan_url = task.get("url", "?")
        visibility = task.get("visibility", "?")
        out.key_value("Latest scan", scan_time)
        out.key_value("Scanned URL", scan_url)
        out.key_value("Visibility", visibility)
        out.blank_pipe()

        # ── Page info ────────────────────────────────────────────────────
        title = page.get("title", "")
        server = page.get("server", "")
        status_code = page.get("status")
        ip = page.get("ip", "")
        country = page.get("country", "")
        asn_name = page.get("asnname", "")

        if title:
            out.key_value("Page title", title)
        if server:
            out.key_value("Server", server)
        if status_code:
            out.key_value("HTTP status", str(status_code))
        if ip:
            loc_parts = [p for p in (country, asn_name) if p]
            suffix = f"  ({', '.join(loc_parts)})" if loc_parts else ""
            out.key_value("IP", f"{ip}{suffix}")
        out.blank_pipe()

        # ── Verdicts ─────────────────────────────────────────────────────
        urlscan_verdict = verdicts.get("urlscan", {})
        community_verdict = verdicts.get("community", {})
        overall_verdict = verdicts.get("overall", {})

        urlscan_score = urlscan_verdict.get("score", 0)
        is_malicious = overall_verdict.get("malicious", False)
        categories = urlscan_verdict.get("categories", [])
        brands = overall_verdict.get("brands", [])

        out.header("Verdict")
        if is_malicious:
            out.warning(f"[bold red]MALICIOUS[/bold red] (score: {urlscan_score})")
        elif urlscan_score < 0:
            out.warning(f"[yellow]Suspicious[/yellow] (score: {urlscan_score})")
        else:
            out.success(f"[green]No threats detected[/green] (score: {urlscan_score})")

        if categories:
            out.key_value("Categories", ", ".join(categories))
        if brands:
            brand_names = [b if isinstance(b, str) else b.get("name", "?")
                          for b in brands]
            if brand_names:
                out.warning(f"Brand impersonation: [bold]{', '.join(brand_names)}[/bold]")

        community_score = community_verdict.get("score", 0)
        community_votes_total = community_verdict.get("votesTotal", 0)
        if community_votes_total > 0:
            community_malicious = community_verdict.get("votesMalicious", 0)
            community_benign = community_verdict.get("votesBenign", 0)
            out.info(
                f"  Community: {community_votes_total} vote(s) - "
                f"[green]{community_benign} benign[/green], "
                f"[red]{community_malicious} malicious[/red]"
            )
        out.blank_pipe()

        # ── Statistics ───────────────────────────────────────────────────
        req_count = stats.get("requests", 0)
        uniq_ips = stats.get("uniqIPs", 0)
        uniq_countries = stats.get("uniqCountries", 0)
        data_length = stats.get("dataLength", 0)

        if req_count or uniq_ips:
            out.header("Page statistics")
            if req_count:
                out.info(f"  {req_count} HTTP request(s)")
            if uniq_ips:
                out.info(f"  {uniq_ips} unique IP(s) contacted across {uniq_countries} country(ies)")
            if data_length:
                size_kb = data_length / 1024
                if size_kb > 1024:
                    out.info(f"  {size_kb / 1024:.1f} MB transferred")
                else:
                    out.info(f"  {size_kb:.0f} KB transferred")
            out.blank_pipe()

        # ── Fetch full result for technologies ───────────────────────────
        if scan_uuid:
            await self._fetch_technologies(scan_uuid, headers)

        # ── Link to full report ──────────────────────────────────────────
        if scan_uuid:
            report_url = f"https://urlscan.io/result/{scan_uuid}/"
            out.key_value("Full report", f"[cyan]{report_url}[/cyan]")
            out.blank_pipe()

    async def _fetch_technologies(
        self, uuid: str, headers: dict[str, str]
    ) -> None:
        """Fetch the full scan result to extract detected technologies."""
        try:
            resp = await self._get(
                f"https://urlscan.io/api/v1/result/{uuid}/",
                headers=headers,
            )
        except Exception:
            return  # silently skip - we already have the search data

        if resp.status_code != 200:
            return

        data = resp.json()

        # Technologies from Wappalyzer processor
        meta = data.get("meta", {})
        processors = meta.get("processors", {})
        wappa = processors.get("wappa", {})
        tech_list = wappa.get("data", [])

        if tech_list:
            out.header("Detected technologies")
            # Group by category
            categorised: dict[str, list[str]] = {}
            for tech in tech_list:
                app = tech.get("app", "?")
                cats = tech.get("categories", [])
                cat_name = cats[0].get("name", "Other") if cats else "Other"
                categorised.setdefault(cat_name, []).append(app)

            for category, apps in sorted(categorised.items()):
                out.info(f"  [bold]{category}:[/bold] {', '.join(sorted(set(apps)))}")
            out.blank_pipe()

        # TLS/certificate info from page
        page = data.get("page", {})
        tls_issuer = page.get("tlsIssuer", "")
        tls_valid_days = page.get("tlsValidDays")
        tls_age_days = page.get("tlsAgeDays")

        if tls_issuer:
            out.header("TLS (from urlscan)")
            out.key_value("Issuer", tls_issuer)
            if tls_valid_days is not None:
                remaining = tls_valid_days - (tls_age_days or 0)
                if remaining < 30:
                    out.key_value("Remaining", f"[yellow]{remaining} days[/yellow]")
                else:
                    out.key_value("Remaining", f"[green]{remaining} days[/green]")
            out.blank_pipe()

        # Interesting lists
        lists = data.get("lists", {})
        link_domains = lists.get("linkDomains", [])
        if link_domains:
            # Show external domains the page links to (limit to 10)
            if len(link_domains) <= 10:
                out.header(f"External link domains ({len(link_domains)})")
                for d in sorted(link_domains):
                    out.info(f"  {d}")
            else:
                out.header(f"External link domains ({len(link_domains)})")
                for d in sorted(link_domains)[:10]:
                    out.info(f"  {d}")
                out.info(f"  [dim]... and {len(link_domains) - 10} more[/dim]")
            out.blank_pipe()
