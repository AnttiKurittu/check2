"""Certificate Transparency module - queries crt.sh for issued certificates."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime

import httpx

from check.modules.base import BaseModule
from check import output as out


class CertTransparency(BaseModule):
    name = "Certificate Transparency"
    description = "Search CT logs for certificates issued to the domain"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"Certificate Transparency logs for {domain}")

        # Query crt.sh JSON API
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(
                    "https://crt.sh/",
                    params={"q": f"%.{domain}", "output": "json"},
                )
            if resp.status_code >= 500:
                out.warning(f"crt.sh is having issues (HTTP {resp.status_code}) - try again later")
                out.blank_pipe()
                return
            if resp.status_code != 200:
                out.warning(f"crt.sh returned status {resp.status_code}")
                out.blank_pipe()
                return

            entries = resp.json()
        except httpx.TimeoutException:
            out.warning("crt.sh request timed out (the service can be slow)")
            out.blank_pipe()
            return
        except Exception as exc:
            out.error("CT Logs", str(exc))
            out.blank_pipe()
            return

        if not entries:
            out.info("No certificates found in CT logs")
            out.blank_pipe()
            return

        out.info(f"Found [bold]{len(entries)}[/bold] certificate log entries")
        out.blank_pipe()

        # ── Extract unique domains (subdomains) ─────────────────────────
        all_names: set[str] = set()
        issuers: Counter[str] = Counter()
        recent_certs: list[dict] = []

        for entry in entries:
            # name_value can contain multiple domains separated by newlines
            raw_names = entry.get("name_value", "")
            for name in raw_names.split("\n"):
                name = name.strip().lower()
                if name and name != domain and not name.startswith("*"):
                    all_names.add(name)

            issuer = entry.get("issuer_name", "")
            if issuer:
                # Simplify issuer to just the org name
                org = _extract_org(issuer)
                if org:
                    issuers[org] += 1

            # Collect for "recent certificates" display
            recent_certs.append(entry)

        # ── Subdomains discovered ────────────────────────────────────────
        # Filter to actual subdomains of the target domain
        subdomains = sorted(
            {n for n in all_names if n.endswith(f".{domain}")},
            key=lambda s: s.split(".")[::-1],
        )

        if subdomains:
            out.header(f"Subdomains discovered ({len(subdomains)})")
            # Show up to 30, group interesting ones
            shown = 0
            for sub in subdomains:
                if shown >= 30:
                    remaining = len(subdomains) - shown
                    out.info(f"  [dim]... and {remaining} more[/dim]")
                    break
                prefix = sub.removesuffix(f".{domain}")
                # Highlight interesting subdomains
                interesting = _is_interesting(prefix)
                if interesting:
                    out.info(f"  [yellow]{sub}[/yellow]  [dim]({interesting})[/dim]")
                else:
                    out.info(f"  {sub}")
                shown += 1
            out.blank_pipe()

        # ── Certificate issuers ──────────────────────────────────────────
        if issuers:
            out.header("Certificate issuers")
            for issuer_name, count in issuers.most_common(5):
                out.info(f"  [bold]{issuer_name}[/bold]  [dim]({count} cert(s))[/dim]")
            out.blank_pipe()

        # ── Most recent certificates ─────────────────────────────────────
        # Sort by not_before descending
        recent_certs.sort(
            key=lambda e: e.get("not_before", ""),
            reverse=True,
        )
        # Deduplicate by (common_name, not_before) to avoid showing same cert many times
        seen: set[tuple[str, str]] = set()
        unique_recent: list[dict] = []
        for cert in recent_certs:
            key = (cert.get("common_name", ""), cert.get("not_before", ""))
            if key not in seen:
                seen.add(key)
                unique_recent.append(cert)

        if unique_recent:
            out.header("Recent certificates (last 5)")
            for cert in unique_recent[:5]:
                cn = cert.get("common_name", "?")
                not_before = cert.get("not_before", "?")
                not_after = cert.get("not_after", "?")
                issuer = _extract_org(cert.get("issuer_name", "")) or "?"

                # Calculate if expired
                status = ""
                try:
                    exp = datetime.fromisoformat(not_after.replace("T", " ").split(".")[0])
                    if exp < datetime.now():
                        status = "  [red]expired[/red]"
                    else:
                        days = (exp - datetime.now()).days
                        if days < 30:
                            status = f"  [yellow]{days}d left[/yellow]"
                except (ValueError, AttributeError):
                    pass

                out.info(f"  [bold]{cn}[/bold]{status}")
                out.info(f"    Issued: {not_before}  Expires: {not_after}")
                out.info(f"    Issuer: [dim]{issuer}[/dim]")

            out.blank_pipe()

        # ── Summary ──────────────────────────────────────────────────────
        out.header("CT summary")
        out.info(f"  [bold]{len(entries)}[/bold] total log entries")
        out.info(f"  [bold]{len(subdomains)}[/bold] unique subdomains discovered")
        out.info(f"  [bold]{len(issuers)}[/bold] distinct certificate issuers")
        if subdomains:
            interesting_count = sum(1 for s in subdomains
                                   if _is_interesting(s.removesuffix(f".{domain}")))
            if interesting_count:
                out.info(f"  [yellow]{interesting_count} potentially interesting subdomain(s)[/yellow]")
        out.blank_pipe()


def _extract_org(issuer_dn: str) -> str:
    """Extract the Organization (O=) from an issuer DN string."""
    m = re.search(r"O=([^,]+)", issuer_dn)
    if m:
        return m.group(1).strip().strip('"')
    # Fall back to CN
    m = re.search(r"CN=([^,]+)", issuer_dn)
    if m:
        return m.group(1).strip().strip('"')
    return ""


# Keywords that suggest interesting infrastructure
_INTERESTING_PREFIXES = {
    "admin": "admin panel",
    "api": "API endpoint",
    "staging": "staging environment",
    "stage": "staging environment",
    "dev": "development",
    "test": "testing",
    "qa": "QA environment",
    "uat": "user acceptance testing",
    "preprod": "pre-production",
    "internal": "internal service",
    "intranet": "intranet",
    "vpn": "VPN gateway",
    "remote": "remote access",
    "ssh": "SSH service",
    "ftp": "FTP service",
    "db": "database",
    "mysql": "MySQL database",
    "postgres": "PostgreSQL database",
    "mongo": "MongoDB",
    "redis": "Redis cache",
    "jenkins": "CI/CD (Jenkins)",
    "gitlab": "GitLab instance",
    "jira": "issue tracker",
    "confluence": "wiki/docs",
    "grafana": "monitoring (Grafana)",
    "kibana": "logging (Kibana)",
    "prometheus": "monitoring",
    "sentry": "error tracking",
    "backup": "backup service",
    "portal": "portal",
    "login": "login page",
    "sso": "single sign-on",
    "auth": "authentication",
    "legacy": "legacy system",
    "old": "old/deprecated",
}


def _is_interesting(prefix: str) -> str:
    """Return a description if the subdomain prefix looks interesting, else empty string."""
    prefix_lower = prefix.lower()
    # Exact match
    if prefix_lower in _INTERESTING_PREFIXES:
        return _INTERESTING_PREFIXES[prefix_lower]
    # Prefix-based match (e.g. "api-v2" matches "api")
    for key, desc in _INTERESTING_PREFIXES.items():
        if prefix_lower.startswith(key + "-") or prefix_lower.startswith(key + "."):
            return desc
    return ""
