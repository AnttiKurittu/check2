"""Infrastructure Detection module - identifies CDN, WAF, hosting type."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket

import httpx

from check.modules.base import BaseModule
from check import output as out


class InfraDetect(BaseModule):
    name = "Infrastructure"
    description = "Detect CDN, WAF, and hosting infrastructure"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"Infrastructure analysis for {domain}")
        out.blank_pipe()

        # Gather signals concurrently
        http_signals, dns_signals = await asyncio.gather(
            self._check_http(domain),
            self._check_dns(domain),
        )

        # Merge all signals
        signals: dict[str, list[str]] = {
            "cdn": [],
            "waf": [],
            "hosting": [],
            "tech": [],
        }
        for sig_list in (http_signals, dns_signals):
            for category, items in sig_list.items():
                signals[category].extend(items)

        # Also check IP-based signals
        if self.target.has_ip:
            ip_signals = _check_ip_range(self.target.ip)
            for category, items in ip_signals.items():
                signals[category].extend(items)

        # Deduplicate
        for key in signals:
            signals[key] = list(dict.fromkeys(signals[key]))

        # ── CDN / Reverse Proxy ──────────────────────────────────────────
        if signals["cdn"]:
            out.header("CDN / Reverse Proxy")
            out.info("  The domain is served through a content delivery network or reverse proxy.")
            out.info("  This means the IP address belongs to the CDN, not the origin server.")
            for item in signals["cdn"]:
                out.info(f"  [green]{item}[/green]")
            out.blank_pipe()

        # ── WAF / DDoS Protection ────────────────────────────────────────
        if signals["waf"]:
            out.header("WAF / DDoS Protection")
            out.info("  A web application firewall or DDoS protection service is in front of the site.")
            for item in signals["waf"]:
                out.info(f"  [green]{item}[/green]")
            out.blank_pipe()

        # ── Hosting provider signals ─────────────────────────────────────
        if signals["hosting"]:
            out.header("Hosting provider")
            for item in signals["hosting"]:
                out.info(f"  {item}")
            out.blank_pipe()

        # ── Technology fingerprints ──────────────────────────────────────
        if signals["tech"]:
            out.header("Technology signals")
            for item in signals["tech"]:
                out.info(f"  {item}")
            out.blank_pipe()

        # ── Infrastructure type assessment ───────────────────────────────
        out.header("Infrastructure summary")
        infra_type = self._assess_infra(signals, domain)
        out.blank_pipe()

    async def _check_http(self, domain: str) -> dict[str, list[str]]:
        """Check HTTP response headers for CDN/WAF/tech fingerprints."""
        signals: dict[str, list[str]] = {
            "cdn": [], "waf": [], "hosting": [], "tech": [],
        }

        try:
            async with httpx.AsyncClient(
                timeout=self.settings.request_timeout,
                follow_redirects=True,
                verify=False,
            ) as client:
                resp = await client.get(f"https://{domain}")
        except Exception:
            try:
                async with httpx.AsyncClient(
                    timeout=self.settings.request_timeout,
                    follow_redirects=True,
                    verify=False,
                ) as client:
                    resp = await client.get(f"http://{domain}")
            except Exception:
                return signals

        headers = {k.lower(): v for k, v in resp.headers.items()}

        # ── CDN detection from headers ───────────────────────────────────
        for hdr, value in headers.items():
            val = value.lower()
            hdr_lower = hdr.lower()

            # Cloudflare
            if hdr_lower == "cf-ray" or hdr_lower == "cf-cache-status":
                signals["cdn"].append("Cloudflare (cf-ray header)")
            if hdr_lower == "server" and "cloudflare" in val:
                signals["cdn"].append("Cloudflare (server header)")

            # Fastly
            if hdr_lower in ("x-served-by", "x-cache") and "cache" in val:
                if "fastly" in val or hdr_lower == "x-fastly-request-id":
                    signals["cdn"].append("Fastly CDN")
            if hdr_lower == "x-fastly-request-id":
                signals["cdn"].append("Fastly CDN")
            if hdr_lower == "via" and "varnish" in val:
                signals["cdn"].append("Varnish cache (possibly Fastly)")

            # Akamai
            if hdr_lower in ("x-akamai-transformed", "x-akamai-request-id"):
                signals["cdn"].append("Akamai CDN")
            if hdr_lower == "server" and "akamaighost" in val:
                signals["cdn"].append("Akamai CDN (AkamaiGHost)")

            # Amazon CloudFront
            if hdr_lower == "x-amz-cf-id" or hdr_lower == "x-amz-cf-pop":
                signals["cdn"].append("Amazon CloudFront")
            if hdr_lower == "server" and "cloudfront" in val:
                signals["cdn"].append("Amazon CloudFront")
            if hdr_lower == "via" and "cloudfront" in val:
                signals["cdn"].append("Amazon CloudFront")

            # Azure CDN / Front Door
            if hdr_lower == "x-azure-ref":
                signals["cdn"].append("Azure Front Door / CDN")
            if hdr_lower == "x-msedge-ref":
                signals["cdn"].append("Azure CDN (Microsoft Edge)")

            # Google Cloud CDN
            if hdr_lower == "via" and "google" in val:
                signals["cdn"].append("Google Cloud CDN or load balancer")

            # Vercel
            if hdr_lower == "x-vercel-id":
                signals["cdn"].append("Vercel Edge Network")
                signals["hosting"].append("Vercel (serverless hosting)")
            if hdr_lower == "server" and "vercel" in val:
                signals["cdn"].append("Vercel Edge Network")

            # Netlify
            if hdr_lower == "x-nf-request-id" or hdr_lower == "server" and "netlify" in val:
                signals["cdn"].append("Netlify CDN")
                signals["hosting"].append("Netlify")

            # Sucuri WAF
            if hdr_lower == "x-sucuri-id" or (hdr_lower == "server" and "sucuri" in val):
                signals["waf"].append("Sucuri WAF")

            # Imperva / Incapsula
            if hdr_lower == "x-iinfo" or hdr_lower == "x-cdn" and "incapsula" in val:
                signals["waf"].append("Imperva (Incapsula) WAF")

            # AWS WAF
            if hdr_lower == "x-amzn-waf-action":
                signals["waf"].append("AWS WAF")

            # ModSecurity
            if hdr_lower == "server" and "mod_security" in val:
                signals["waf"].append("ModSecurity WAF")

        # ── Technology detection from headers ────────────────────────────
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")

        if server:
            # Extract server software
            for pattern, tech in _SERVER_PATTERNS:
                if re.search(pattern, server, re.IGNORECASE):
                    signals["tech"].append(tech)

        if powered:
            signals["tech"].append(f"Backend: {powered}")

        # Check for common platforms via headers/cookies
        set_cookie = headers.get("set-cookie", "")
        if "wp_" in set_cookie.lower() or "wordpress" in set_cookie.lower():
            signals["tech"].append("WordPress detected (cookies)")
        if "phpsessid" in set_cookie.lower():
            signals["tech"].append("PHP session detected")
        if "jsessionid" in set_cookie.lower():
            signals["tech"].append("Java application server (JSESSIONID)")
        if "asp.net" in set_cookie.lower() or "aspnet" in set_cookie.lower():
            signals["tech"].append("ASP.NET application")

        aspnet_ver = headers.get("x-aspnet-version", "")
        if aspnet_ver:
            signals["tech"].append(f"ASP.NET {aspnet_ver}")

        generator = headers.get("x-generator", "")
        if generator:
            signals["tech"].append(f"Generator: {generator}")

        return signals

    async def _check_dns(self, domain: str) -> dict[str, list[str]]:
        """Check DNS records for CDN/hosting fingerprints."""
        signals: dict[str, list[str]] = {
            "cdn": [], "waf": [], "hosting": [], "tech": [],
        }

        # Check CNAME - many CDNs require a CNAME to their edge
        cnames = await self._dns_query(domain, "CNAME")
        for cname in cnames:
            cname_lower = cname.lower().rstrip(".")

            for pattern, provider, category in _CNAME_PATTERNS:
                if pattern in cname_lower:
                    signals[category].append(f"{provider} (CNAME: {cname_lower})")

        # Check NS records for managed DNS
        try:
            ns_records = await self._dns_query(domain, "NS")
        except Exception:
            ns_records = []

        for ns in ns_records:
            ns_lower = ns.lower().rstrip(".")
            for pattern, provider in _NS_PATTERNS:
                if pattern in ns_lower:
                    signals["hosting"].append(f"DNS: {provider}")

        # Check for multiple A records (load balancing / anycast)
        a_records = await self._dns_query(domain, "A")
        if len(a_records) > 1:
            signals["hosting"].append(
                f"Multiple A records ({len(a_records)} IPs) - load balanced or anycast"
            )

        return signals

    def _assess_infra(self, signals: dict[str, list[str]], domain: str) -> str:
        """Produce a plain-English infrastructure assessment."""
        has_cdn = bool(signals["cdn"])
        has_waf = bool(signals["waf"])

        if has_cdn:
            cdn_names = ", ".join(dict.fromkeys(
                s.split("(")[0].strip() for s in signals["cdn"]
            ))
            out.info(
                f"  [green]Behind CDN:[/green] [bold]{cdn_names}[/bold]"
            )
            out.info(
                "  The visible IP belongs to the CDN, not the actual server."
            )
            out.info(
                "  The origin server's real IP is hidden behind the CDN."
            )
            if has_waf:
                waf_names = ", ".join(dict.fromkeys(
                    s.split("(")[0].strip() for s in signals["waf"]
                ))
                out.info(
                    f"  [green]WAF protection:[/green] [bold]{waf_names}[/bold]"
                )
        elif has_waf:
            waf_names = ", ".join(dict.fromkeys(
                s.split("(")[0].strip() for s in signals["waf"]
            ))
            out.info(
                f"  [green]WAF protection:[/green] [bold]{waf_names}[/bold]"
            )
            out.info(
                "  Traffic is filtered through a WAF before reaching the origin."
            )
        else:
            out.info(
                "  [yellow]No CDN or WAF detected[/yellow] - "
                "the server appears to be directly exposed."
            )
            out.info(
                "  This could mean dedicated hosting or the CDN is not detectable."
            )

        # Hosting type assessment
        hosting_clues = signals["hosting"]
        if hosting_clues:
            providers = [h for h in hosting_clues if not h.startswith("Multiple") and not h.startswith("DNS:")]
            dns_providers = [h for h in hosting_clues if h.startswith("DNS:")]
            multi = [h for h in hosting_clues if h.startswith("Multiple")]

            if providers:
                out.info(f"  Hosting: [bold]{'; '.join(providers)}[/bold]")
            if dns_providers:
                out.info(f"  {'; '.join(dns_providers)}")
            if multi:
                out.info(f"  [dim]{'; '.join(multi)}[/dim]")

        return "assessed"


# ── IP range fingerprints ────────────────────────────────────────────────

# Known CDN/cloud IP ranges (simplified - just well-known prefixes)
_IP_RANGES: list[tuple[str, str, str]] = [
    # Cloudflare
    ("104.16.0.0/12", "Cloudflare", "cdn"),
    ("172.64.0.0/13", "Cloudflare", "cdn"),
    ("173.245.48.0/20", "Cloudflare", "cdn"),
    ("103.21.244.0/22", "Cloudflare", "cdn"),
    ("103.22.200.0/22", "Cloudflare", "cdn"),
    ("103.31.4.0/22", "Cloudflare", "cdn"),
    ("141.101.64.0/18", "Cloudflare", "cdn"),
    ("108.162.192.0/18", "Cloudflare", "cdn"),
    ("190.93.240.0/20", "Cloudflare", "cdn"),
    ("188.114.96.0/20", "Cloudflare", "cdn"),
    ("197.234.240.0/22", "Cloudflare", "cdn"),
    ("198.41.128.0/17", "Cloudflare", "cdn"),
    ("162.158.0.0/15", "Cloudflare", "cdn"),
    ("131.0.72.0/22", "Cloudflare", "cdn"),
    # Fastly
    ("151.101.0.0/16", "Fastly", "cdn"),
    ("199.232.0.0/16", "Fastly", "cdn"),
    # Akamai (some ranges)
    ("23.0.0.0/12", "Akamai", "cdn"),
    ("104.64.0.0/10", "Akamai", "cdn"),
    # Amazon CloudFront
    ("13.224.0.0/14", "Amazon CloudFront", "cdn"),
    ("13.32.0.0/15", "Amazon CloudFront", "cdn"),
    ("13.249.0.0/16", "Amazon CloudFront", "cdn"),
    ("52.84.0.0/14", "Amazon CloudFront", "cdn"),
    ("99.84.0.0/16", "Amazon CloudFront", "cdn"),
    ("143.204.0.0/16", "Amazon CloudFront", "cdn"),
    ("204.246.164.0/22", "Amazon CloudFront", "cdn"),
    ("205.251.200.0/21", "Amazon CloudFront", "cdn"),
    # AWS general
    ("3.0.0.0/8", "AWS (generic)", "hosting"),
    ("52.0.0.0/11", "AWS (generic)", "hosting"),
    ("54.0.0.0/8", "AWS (generic)", "hosting"),
    # Azure
    ("13.64.0.0/11", "Microsoft Azure", "hosting"),
    ("20.0.0.0/8", "Microsoft Azure", "hosting"),
    ("40.64.0.0/10", "Microsoft Azure", "hosting"),
    # Google Cloud
    ("34.0.0.0/9", "Google Cloud", "hosting"),
    ("35.184.0.0/13", "Google Cloud", "hosting"),
    # DigitalOcean
    ("64.225.0.0/16", "DigitalOcean", "hosting"),
    ("138.68.0.0/16", "DigitalOcean", "hosting"),
    ("159.65.0.0/16", "DigitalOcean", "hosting"),
    ("167.99.0.0/16", "DigitalOcean", "hosting"),
    # Hetzner
    ("88.198.0.0/16", "Hetzner", "hosting"),
    ("136.243.0.0/16", "Hetzner", "hosting"),
    ("138.201.0.0/16", "Hetzner", "hosting"),
    ("144.76.0.0/16", "Hetzner", "hosting"),
    ("148.251.0.0/16", "Hetzner", "hosting"),
    ("178.63.0.0/16", "Hetzner", "hosting"),
    # OVH
    ("51.38.0.0/16", "OVH", "hosting"),
    ("51.68.0.0/16", "OVH", "hosting"),
    ("51.77.0.0/16", "OVH", "hosting"),
    ("51.89.0.0/16", "OVH", "hosting"),
    ("51.91.0.0/16", "OVH", "hosting"),
    # Linode (Akamai Connected Cloud)
    ("172.104.0.0/15", "Linode / Akamai Cloud", "hosting"),
    ("139.162.0.0/16", "Linode / Akamai Cloud", "hosting"),
]

# Pre-parse networks for fast lookup
_PARSED_RANGES: list[tuple[ipaddress.IPv4Network, str, str]] = []
for _cidr, _provider, _cat in _IP_RANGES:
    try:
        _PARSED_RANGES.append((ipaddress.IPv4Network(_cidr), _provider, _cat))
    except ValueError:
        pass


def _check_ip_range(ip: str) -> dict[str, list[str]]:
    """Check if the IP falls within known CDN/cloud provider ranges."""
    signals: dict[str, list[str]] = {
        "cdn": [], "waf": [], "hosting": [], "tech": [],
    }
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return signals

    for network, provider, category in _PARSED_RANGES:
        if addr in network:
            signals[category].append(f"{provider} IP range ({network})")
            break  # Take the first (most specific) match

    return signals


# ── Header-based patterns ────────────────────────────────────────────────

_SERVER_PATTERNS: list[tuple[str, str]] = [
    (r"nginx", "Nginx web server"),
    (r"apache", "Apache HTTP Server"),
    (r"litespeed", "LiteSpeed web server"),
    (r"iis", "Microsoft IIS"),
    (r"openresty", "OpenResty (Nginx-based)"),
    (r"caddy", "Caddy web server"),
    (r"envoy", "Envoy proxy"),
    (r"traefik", "Traefik reverse proxy"),
    (r"gunicorn", "Gunicorn (Python WSGI)"),
    (r"uvicorn", "Uvicorn (Python ASGI)"),
    (r"kestrel", "Kestrel (.NET)"),
    (r"cowboy", "Cowboy (Erlang/Elixir)"),
]

_CNAME_PATTERNS: list[tuple[str, str, str]] = [
    ("cloudflare", "Cloudflare", "cdn"),
    ("cloudfront.net", "Amazon CloudFront", "cdn"),
    ("fastly.net", "Fastly", "cdn"),
    ("akamaiedge.net", "Akamai", "cdn"),
    ("akamai.net", "Akamai", "cdn"),
    ("edgekey.net", "Akamai", "cdn"),
    ("azureedge.net", "Azure CDN", "cdn"),
    ("azurefd.net", "Azure Front Door", "cdn"),
    ("trafficmanager.net", "Azure Traffic Manager", "cdn"),
    ("googleapis.com", "Google Cloud", "hosting"),
    ("googlehosted.com", "Google Cloud", "hosting"),
    ("herokuapp.com", "Heroku", "hosting"),
    ("netlify.app", "Netlify", "cdn"),
    ("vercel.app", "Vercel", "cdn"),
    ("github.io", "GitHub Pages", "hosting"),
    ("gitlab.io", "GitLab Pages", "hosting"),
    ("amazonaws.com", "AWS", "hosting"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", "hosting"),
    ("wpengine.com", "WP Engine (managed WordPress)", "hosting"),
    ("pantheon.io", "Pantheon (managed hosting)", "hosting"),
    ("incapdns.net", "Imperva (Incapsula)", "waf"),
    ("sucuri.net", "Sucuri", "waf"),
    ("edgecastcdn.net", "Edgecast CDN", "cdn"),
    ("stackpathdns.com", "StackPath CDN", "cdn"),
    ("cdn77.org", "CDN77", "cdn"),
    ("impervadns.net", "Imperva", "waf"),
]

_NS_PATTERNS: list[tuple[str, str]] = [
    ("cloudflare.com", "Cloudflare DNS"),
    ("awsdns", "Amazon Route 53"),
    ("azure-dns", "Azure DNS"),
    ("googledomains.com", "Google Domains DNS"),
    ("google.com", "Google Cloud DNS"),
    ("digitalocean.com", "DigitalOcean DNS"),
    ("hetzner.com", "Hetzner DNS"),
    ("domaincontrol.com", "GoDaddy DNS"),
    ("registrar-servers.com", "Namecheap DNS"),
    ("dnsimple.com", "DNSimple"),
    ("dynect.net", "Oracle Dyn DNS"),
]
