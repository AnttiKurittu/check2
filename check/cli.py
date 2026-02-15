"""CLI entry point -- argument parsing, target resolution, and orchestration."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import socket
import sys
import time

import dns.resolver

from check import __version__
from check.config import Settings
from check.models import Target
from check.modules import ALL_MODULES
from check.modules.base import BaseModule
from check.runner import run_modules
from check import output as out


# ── Module selection groups ────────────────────────────────────────────────

PROBE_MODULES = {"Ping", "Port Scan", "HTTP Headers", "SSL Certificate",
                  "Security Headers", "Infrastructure"}
INTEL_MODULES = {
    "VirusTotal", "Passive DNS", "AbuseIPDB", "Shodan", "GreyNoise",
    "AlienVault OTX", "URLhaus", "urlscan.io", "ThreatFox",
    "Google Safe Browsing",
}
LIST_MODULES = {"DNS Blacklists"}
LOCAL_MODULES = {"DNS Resolve", "GeoIP", "WHOIS", "Email Security",
                 "Certificate Transparency"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="check2",
        description="check2 -- IP & domain intelligence tool",
    )
    p.add_argument("target", nargs="?", help="IP address or domain to investigate")
    p.add_argument("-i", "--ip", metavar="IP", help="Target IP address")
    p.add_argument("-d", "--domain", metavar="DOMAIN", help="Target domain name")
    p.add_argument("-a", "--all", action="store_true", help="Run all modules")

    # Module groups
    p.add_argument("-p", "--probes", action="store_true",
                   help="Run probe modules (ping, portscan, headers, cert)")
    p.add_argument("-t", "--threat-intel", action="store_true",
                   help="Run threat intelligence modules")
    p.add_argument("-l", "--lists", action="store_true",
                   help="Run blacklist/blocklist modules")

    # Individual modules
    p.add_argument("--ping", action="store_true", help="Ping target")
    p.add_argument("--ports", action="store_true", help="Port scan")
    p.add_argument("--headers", action="store_true", help="HTTP headers")
    p.add_argument("--cert", action="store_true", help="TLS certificate info")
    p.add_argument("--dns", action="store_true", help="DNS records")
    p.add_argument("--geo", action="store_true", help="GeoIP lookup")
    p.add_argument("--whois", action="store_true", help="WHOIS lookup")
    p.add_argument("--vt", action="store_true", help="VirusTotal")
    p.add_argument("--abuse", action="store_true", help="AbuseIPDB")
    p.add_argument("--shodan", action="store_true", help="Shodan")
    p.add_argument("--greynoise", action="store_true", help="GreyNoise")
    p.add_argument("--otx", action="store_true", help="AlienVault OTX")
    p.add_argument("--urlhaus", action="store_true", help="URLhaus")
    p.add_argument("--threatfox", action="store_true", help="ThreatFox")
    p.add_argument("--safebrowsing", action="store_true", help="Google Safe Browsing")
    p.add_argument("--dnsbl", action="store_true", help="DNS blacklists")
    p.add_argument("--email", action="store_true", help="Email security (SPF/DMARC/DKIM)")
    p.add_argument("--sec-headers", action="store_true", help="Security header analysis")
    p.add_argument("--ct", action="store_true", help="Certificate Transparency logs")
    p.add_argument("--infra", action="store_true", help="Infrastructure detection (CDN/WAF)")
    p.add_argument("--urlscan", action="store_true", help="urlscan.io lookup")
    p.add_argument("--pdns", action="store_true", help="Passive DNS (VirusTotal)")

    # Output options
    p.add_argument("--no-banner", action="store_true", help="Suppress banner")
    p.add_argument("--no-report", action="store_true", help="Suppress HTML report generation")
    p.add_argument("--json", action="store_true", help="Output JSON to stdout (suppresses terminal output)")
    p.add_argument("-V", "--version", action="version", version=f"check2 {__version__}")

    return p


FLAG_TO_MODULE = {
    "ping": "Ping",
    "ports": "Port Scan",
    "headers": "HTTP Headers",
    "cert": "SSL Certificate",
    "dns": "DNS Resolve",
    "geo": "GeoIP",
    "whois": "WHOIS",
    "vt": "VirusTotal",
    "abuse": "AbuseIPDB",
    "shodan": "Shodan",
    "greynoise": "GreyNoise",
    "otx": "AlienVault OTX",
    "urlhaus": "URLhaus",
    "threatfox": "ThreatFox",
    "safebrowsing": "Google Safe Browsing",
    "dnsbl": "DNS Blacklists",
    "email": "Email Security",
    "sec_headers": "Security Headers",
    "ct": "Certificate Transparency",
    "infra": "Infrastructure",
    "urlscan": "urlscan.io",
    "pdns": "Passive DNS",
}


def _resolve_target(args: argparse.Namespace) -> Target:
    """Turn CLI arguments into a resolved Target."""
    raw = args.target or args.ip or args.domain or ""
    if not raw:
        out.error("Target", "No target specified. Use: check2 <ip-or-domain>")
        sys.exit(1)

    # Strip protocol prefix and path
    raw_clean = raw.replace("https://", "").replace("http://", "").split("/")[0]

    # Determine if it's an IP or domain
    try:
        ipaddress.ip_address(raw_clean)
        return _target_from_ip(raw_clean)
    except ValueError:
        return _target_from_domain(raw_clean)


def _target_from_ip(ip: str) -> Target:
    """Build a Target starting from an IP address."""
    target = Target(raw=ip, ip=ip)

    # Try reverse DNS
    try:
        fqdn = socket.getfqdn(ip)
        if fqdn and fqdn != ip and not fqdn.endswith(".in-addr.arpa"):
            target.domain = fqdn
            out.info(f"Reverse DNS: {fqdn}")
    except Exception:
        pass

    return target


def _target_from_domain(domain: str) -> Target:
    """Build a Target starting from a domain name -- resolve it to an IP."""
    target = Target(raw=domain, domain=domain)

    try:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
        answers = resolver.resolve(domain, "A")
        target.ip = str(answers[0])
        out.info(f"Resolved {domain} -> {target.ip} ({len(answers)} A record(s))")
    except dns.resolver.NXDOMAIN:
        out.warning(f"NXDOMAIN -- {domain} does not exist in public DNS")
    except dns.resolver.NoAnswer:
        out.warning(f"No A records returned for {domain}")
    except Exception as exc:
        out.warning(f"DNS resolution failed: {exc}")

    # Cross-check with local resolver
    if target.has_ip:
        try:
            local_ip = socket.gethostbyname(domain)
            if local_ip != target.ip:
                out.warning(f"Local DNS resolves to {local_ip} (differs from public {target.ip})")
        except socket.gaierror:
            pass

    return target


def _select_modules(args: argparse.Namespace) -> list[type[BaseModule]]:
    """Determine which modules to run based on CLI flags."""
    selected_names: set[str] = set()

    # Group flags
    if args.all:
        selected_names = {m.name for m in ALL_MODULES}
    else:
        if args.probes:
            selected_names |= PROBE_MODULES
        if args.threat_intel:
            selected_names |= INTEL_MODULES
        if args.lists:
            selected_names |= LIST_MODULES

        # Individual flags
        for flag, mod_name in FLAG_TO_MODULE.items():
            if getattr(args, flag, False):
                selected_names.add(mod_name)

    # Default: if nothing selected, run everything
    if not selected_names:
        selected_names = {m.name for m in ALL_MODULES}

    # Preserve the order defined in ALL_MODULES
    return [m for m in ALL_MODULES if m.name in selected_names]


async def _async_main(args: argparse.Namespace) -> None:
    settings = Settings.load()

    # JSON mode: redirect terminal output to devnull so stdout stays clean.
    # The ReportEntry collector still captures everything.
    if args.json:
        import io as _io
        out.console = out.Console(
            file=_io.StringIO(), highlight=False, force_terminal=True,
        )

    if not args.no_banner and not args.json:
        out.banner()

    # Show API key status
    keys = settings.available_keys()
    configured = [k for k, v in keys.items() if v]
    missing = [k for k, v in keys.items() if not v]
    if configured:
        out.info(f"[green]API keys configured:[/green] {', '.join(configured)}")
    if missing:
        out.info(f"[dim]No API key for:[/dim] {', '.join(missing)}")
    out.blank_pipe()

    # Resolve target
    target = _resolve_target(args)
    out.header(f"Target: [bold]{target.summary}[/bold]")
    if target.is_private:
        out.warning("Target is a private/RFC1918 address -- some modules may not work")
    out.blank_pipe()

    # Select & run modules
    modules = _select_modules(args)
    out.info(f"Running {len(modules)} module(s)...")
    out.blank_pipe()

    t0 = time.perf_counter()
    results = await run_modules(modules, target, settings)
    elapsed = time.perf_counter() - t0

    # Summary
    out.run_summary(results, elapsed)

    # HTML report
    report_path = None
    if not args.no_report:
        from check.report import save_report

        report_path = save_report(
            entries=out.get_report_entries(),
            target_summary=target.summary,
            results=results,
            elapsed=elapsed,
            target_ip=target.ip or "",
            target_domain=target.domain or "",
        )
        if not args.json:
            out.console.print(
                f"[dim] |  Report saved to [bold]{report_path}[/bold][/dim]"
            )

    # JSON output
    if args.json:
        from check.json_output import build_json
        json_str = build_json(
            entries=out.get_report_entries(),
            target=target,
            results=results,
            elapsed=elapsed,
            report_path=str(report_path) if report_path else None,
        )
        sys.stdout.write(json_str + "\n")
        sys.stdout.flush()

    out.clear_report_entries()


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        asyncio.run(_async_main(args))
    except KeyboardInterrupt:
        out.console.print("\n[dim]Interrupted.[/dim]")
        sys.exit(130)


if __name__ == "__main__":
    main()
