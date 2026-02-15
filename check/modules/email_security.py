"""Email Security module -- parses SPF, DMARC, DKIM and checks MX/SMTP."""

from __future__ import annotations

import asyncio
import base64
import re

from check.modules.base import BaseModule
from check import output as out

# Well-known DKIM selectors used by common providers
DKIM_SELECTORS = [
    "default",          # Generic
    "google",           # Google Workspace
    "selector1",        # Microsoft 365
    "selector2",        # Microsoft 365
    "k1",               # Mailchimp
    "s1",               # Generic
    "s2",               # Generic
    "dkim",             # Generic
    "mail",             # Generic
    "smtp",             # Generic
    "cm",               # Campaign Monitor
    "mandrill",         # Mandrill / Mailchimp Transactional
    "everlytickey1",    # Everlytic
    "mxvault",          # MxVault
]

SMTP_PORTS = {25: "SMTP", 465: "SMTPS", 587: "SMTP/STARTTLS"}


class EmailSecurity(BaseModule):
    name = "Email Security"
    description = "Parse SPF, DMARC, DKIM records and check MX/SMTP"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"Email security analysis for {domain}")
        out.blank_pipe()

        # Run checks sequentially so each section prints its header
        # then its results before the next one starts.
        verdicts: list[str] = []

        checks = [
            self._check_mx(domain),
            self._check_spf(domain),
            self._check_dmarc(domain),
            self._check_dkim(domain),
        ]
        if self.target.has_ip:
            checks.append(self._check_smtp_ports())

        for coro in checks:
            try:
                v = await coro
                if isinstance(v, str) and v:
                    verdicts.append(v)
            except Exception as exc:
                out.error("Email Security", str(exc))

        # Overall assessment
        out.header("Email security summary")
        if verdicts:
            for v in verdicts:
                out.info(v)
        else:
            out.warning("Could not assess email security")
        out.blank_pipe()

    # ---- MX ---------------------------------------------------------------

    async def _check_mx(self, domain: str) -> str:
        out.header("MX records")
        records = await self._dns_query(domain, "MX")

        if not records:
            out.warning("No MX records found - domain cannot receive email")
            return "[yellow]MX: none[/yellow]"

        # Parse "priority host" pairs
        mx_list: list[tuple[int, str]] = []
        for r in records:
            parts = r.split(None, 1)
            if len(parts) == 2:
                try:
                    mx_list.append((int(parts[0]), parts[1]))
                except ValueError:
                    mx_list.append((0, r))
            else:
                mx_list.append((0, r))

        mx_list.sort(key=lambda x: x[0])

        # Null MX check (RFC 7505)
        if len(mx_list) == 1 and mx_list[0][1].strip().rstrip(".") == "":
            out.warning("Null MX (RFC 7505) - domain explicitly rejects all email")
            return "[yellow]MX: null (rejects mail)[/yellow]"

        for prio, host in mx_list:
            out.info(f"  [bold]{prio:>3}[/bold]  {host}")

        # Detect known providers
        providers = set()
        for _, host in mx_list:
            h = host.lower()
            if "google" in h or "gmail" in h:
                providers.add("Google Workspace")
            elif "outlook" in h or "protection.outlook" in h:
                providers.add("Microsoft 365")
            elif "pphosted" in h or "proofpoint" in h:
                providers.add("Proofpoint")
            elif "mimecast" in h:
                providers.add("Mimecast")
            elif "barracuda" in h:
                providers.add("Barracuda")

        if providers:
            out.info(f"  Provider(s): {', '.join(sorted(providers))}")

        out.blank_pipe()
        return f"[green]MX: {len(mx_list)} record(s)[/green]"

    # ---- SPF --------------------------------------------------------------

    async def _check_spf(self, domain: str) -> str:
        out.header("SPF record")
        txt_records = await self._dns_query(domain, "TXT")

        # DNS TXT records can be split across multiple 255-byte quoted strings.
        # Join fragments and strip quotes to get the full record.
        cleaned = [_join_txt(r) for r in txt_records]
        spf_records = [r for r in cleaned if r.startswith("v=spf1")]

        if not spf_records:
            out.warning("No SPF record found - any server can claim to send as this domain")
            return "[red]SPF: missing[/red]"

        if len(spf_records) > 1:
            out.warning(
                f"Multiple SPF records found ({len(spf_records)}) - "
                "this is an RFC 7208 violation and may cause delivery failures"
            )

        spf = spf_records[0]
        out.info(f"[dim]{spf}[/dim]")
        out.blank_pipe()

        # Parse mechanisms
        tokens = spf.split()[1:]  # skip "v=spf1"
        qualifier_map = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
        verdict = ""
        lookup_count = 0

        for token in tokens:
            # Extract qualifier
            if token[0] in "+-~?":
                qual = token[0]
                mech = token[1:]
            else:
                qual = "+"  # default is pass
                mech = token

            qual_word = qualifier_map.get(qual, "pass")

            # Explain each mechanism
            if mech == "all":
                explanation, color = _explain_all(qual)
                out.info(f"  {explanation}")
                verdict = _spf_verdict(qual)
            elif mech.startswith("ip4:"):
                addr = mech[4:]
                out.info(f"  [green]{qual_word}[/green] IPv4 range [bold]{addr}[/bold]")
            elif mech.startswith("ip6:"):
                addr = mech[4:]
                out.info(f"  [green]{qual_word}[/green] IPv6 range [bold]{addr}[/bold]")
            elif mech.startswith("include:"):
                inc = mech[8:]
                lookup_count += 1
                out.info(f"  [green]{qual_word}[/green] include policy of [bold]{inc}[/bold]")
            elif mech.startswith("a:") or mech == "a":
                target = mech[2:] if ":" in mech else domain
                lookup_count += 1
                out.info(f"  [green]{qual_word}[/green] IPs in A record of [bold]{target}[/bold]")
            elif mech.startswith("mx:") or mech == "mx":
                target = mech[3:] if ":" in mech else domain
                lookup_count += 1
                out.info(f"  [green]{qual_word}[/green] IPs of MX servers of [bold]{target}[/bold]")
            elif mech.startswith("redirect="):
                target = mech[9:]
                lookup_count += 1
                out.info(f"  [yellow]redirect[/yellow] -> use SPF policy of [bold]{target}[/bold]")
            elif mech.startswith("exists:"):
                target = mech[7:]
                lookup_count += 1
                out.info(f"  [yellow]{qual_word}[/yellow] macro check: exists [bold]{target}[/bold]")
            elif mech.startswith("ptr"):
                lookup_count += 1
                out.warning(f"  [yellow]ptr[/yellow] mechanism (deprecated, slow, RFC discourages use)")
            elif mech.startswith("exp="):
                out.info(f"  [dim]explanation: {mech[4:]}[/dim]")
            else:
                out.info(f"  [dim]{qual}{mech}[/dim]")

        # DNS lookup limit warning
        if lookup_count > 10:
            out.warning(
                f"  SPF uses ~{lookup_count} DNS lookups - "
                "exceeding the 10-lookup limit may cause validation failures"
            )
        elif lookup_count > 7:
            out.info(
                f"  [yellow]~{lookup_count} DNS lookups[/yellow] "
                "(limit is 10, getting close)"
            )

        out.blank_pipe()
        return verdict or "[yellow]SPF: present (no 'all' mechanism)[/yellow]"

    # ---- DMARC ------------------------------------------------------------

    async def _check_dmarc(self, domain: str) -> str:
        out.header("DMARC record")
        records = await self._dns_query(f"_dmarc.{domain}", "TXT")

        cleaned = [_join_txt(r) for r in records]
        dmarc_records = [r for r in cleaned if r.startswith("v=DMARC1")]

        if not dmarc_records:
            out.warning(
                "No DMARC record found - receiving servers have no policy "
                "guidance for failed authentication"
            )
            return "[red]DMARC: missing[/red]"

        raw = dmarc_records[0]
        out.info(f"[dim]{raw}[/dim]")
        out.blank_pipe()

        tags = _parse_dmarc_tags(raw)

        # Policy
        policy = tags.get("p", "none")
        policy_explanations = {
            "none": ("Monitor only - failed messages are still delivered", "yellow"),
            "quarantine": ("Suspicious messages go to spam/junk", "green"),
            "reject": ("Failed messages are rejected outright", "green"),
        }
        expl, color = policy_explanations.get(policy, (policy, "dim"))
        out.info(f"  Policy ([bold]p={policy}[/bold]): [{color}]{expl}[/{color}]")

        # Subdomain policy
        sp = tags.get("sp")
        if sp:
            sp_expl, sp_color = policy_explanations.get(sp, (sp, "dim"))
            out.info(f"  Subdomain policy ([bold]sp={sp}[/bold]): [{sp_color}]{sp_expl}[/{sp_color}]")

        # Percentage
        pct = tags.get("pct")
        if pct and pct != "100":
            out.info(f"  Applied to [bold]{pct}%[/bold] of messages (ramping up)")

        # Alignment
        adkim = tags.get("adkim", "r")
        aspf = tags.get("aspf", "r")
        align_mode = {"r": "relaxed", "s": "strict"}
        out.info(
            f"  Alignment: DKIM=[bold]{align_mode.get(adkim, adkim)}[/bold], "
            f"SPF=[bold]{align_mode.get(aspf, aspf)}[/bold]"
        )

        # Reporting
        rua = tags.get("rua")
        ruf = tags.get("ruf")
        if rua:
            out.info(f"  Aggregate reports -> [bold]{rua}[/bold]")
        if ruf:
            out.info(f"  Forensic reports  -> [bold]{ruf}[/bold]")
        if not rua and not ruf:
            out.info("  [yellow]No reporting URIs configured[/yellow]")

        # Failure options
        fo = tags.get("fo")
        if fo:
            fo_map = {
                "0": "report if all mechanisms fail",
                "1": "report if any mechanism fails",
                "d": "report DKIM failures",
                "s": "report SPF failures",
            }
            fo_parts = [fo_map.get(f.strip(), f.strip()) for f in fo.split(":")]
            out.info(f"  Failure reporting: {', '.join(fo_parts)}")

        out.blank_pipe()

        # Verdict
        if policy == "reject":
            return "[green]DMARC: reject (strict)[/green]"
        elif policy == "quarantine":
            return "[green]DMARC: quarantine[/green]"
        else:
            return "[yellow]DMARC: none (monitor only)[/yellow]"

    # ---- DKIM -------------------------------------------------------------

    async def _check_dkim(self, domain: str) -> str:
        out.header("DKIM selectors")

        sem = asyncio.Semaphore(5)
        found: list[tuple[str, str]] = []

        async def _probe(selector: str) -> None:
            async with sem:
                qname = f"{selector}._domainkey.{domain}"
                records = await self._dns_query(qname, "TXT")
                if records:
                    # Rejoin multi-part TXT and strip quotes
                    full = " ".join(r.strip('"') for r in records)
                    found.append((selector, full))

        await asyncio.gather(*[_probe(s) for s in DKIM_SELECTORS])

        if not found:
            out.warning(
                f"No DKIM records found for {len(DKIM_SELECTORS)} common selectors - "
                "DKIM may use a custom selector or not be configured"
            )
            out.blank_pipe()
            return "[yellow]DKIM: not found (common selectors)[/yellow]"

        for selector, record in sorted(found):
            out.info(f"  [green]Found[/green] selector [bold]{selector}[/bold]")

            tags = _parse_dkim_tags(record)
            key_type = tags.get("k", "rsa")
            out.info(f"    Key type: [bold]{key_type}[/bold]")

            # Estimate key size from base64 public key
            pub_b64 = tags.get("p", "")
            if pub_b64:
                try:
                    key_bytes = base64.b64decode(pub_b64)
                    bits = len(key_bytes) * 8
                    if bits < 1024:
                        out.info(f"    Key size: [red]~{bits} bits (weak, should be >= 1024)[/red]")
                    elif bits < 2048:
                        out.info(f"    Key size: [yellow]~{bits} bits (consider upgrading to 2048)[/yellow]")
                    else:
                        out.info(f"    Key size: [green]~{bits} bits[/green]")
                except Exception:
                    pass

            # Service type
            svc = tags.get("s", "*")
            if svc != "*":
                out.info(f"    Service type: {svc}")

            # Testing mode
            testing = tags.get("t", "")
            if "y" in testing:
                out.warning("    [yellow]Testing mode (t=y) - signatures not enforced[/yellow]")

        out.blank_pipe()

        count = len(found)
        return f"[green]DKIM: {count} selector(s) found[/green]"

    # ---- SMTP ports -------------------------------------------------------

    async def _check_smtp_ports(self) -> str:
        ip = self.target.ip
        out.header("SMTP port check")

        results: list[tuple[int, str, bool]] = []

        async def _probe(port: int, name: str) -> None:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=3,
                )
                writer.close()
                await writer.wait_closed()
                results.append((port, name, True))
            except (OSError, asyncio.TimeoutError):
                results.append((port, name, False))

        await asyncio.gather(*[_probe(p, n) for p, n in SMTP_PORTS.items()])
        results.sort(key=lambda x: x[0])

        open_ports = []
        for port, name, is_open in results:
            if is_open:
                out.success(f"  [bold]{port}/tcp[/bold]  {name:<14}  open")
                open_ports.append(f"{port}")
            else:
                out.info(f"  [dim]{port}/tcp  {name:<14}  closed[/dim]")

        out.blank_pipe()

        if open_ports:
            return f"[green]SMTP: port(s) {', '.join(open_ports)} open[/green]"
        return "[dim]SMTP: no ports open[/dim]"


# ---- Parsing helpers (module-private) -------------------------------------

def _join_txt(record: str) -> str:
    """Join multi-part DNS TXT record strings and strip surrounding quotes.

    DNS TXT records longer than 255 bytes are split into multiple quoted
    fragments like:  '"v=spf1 ip4:1.2.3" ".4/24 -all"'
    This helper reassembles them into a single clean string.
    """
    return record.replace('" "', "").strip('"')


def _parse_dmarc_tags(raw: str) -> dict[str, str]:
    """Parse 'v=DMARC1; p=reject; rua=...' into a dict."""
    tags: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    return tags


def _parse_dkim_tags(raw: str) -> dict[str, str]:
    """Parse 'v=DKIM1; k=rsa; p=MII...' into a dict."""
    tags: dict[str, str] = {}
    # DKIM records can span multiple TXT strings joined with spaces
    clean = raw.replace("\n", "").replace("\r", "")
    for part in clean.split(";"):
        part = part.strip()
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip().replace(" ", "")
    return tags


def _explain_all(qualifier: str) -> tuple[str, str]:
    """Explain the 'all' mechanism with its qualifier."""
    if qualifier == "-":
        return "[green]hardfail (-all)[/green]: reject mail from unlisted sources", "green"
    elif qualifier == "~":
        return "[yellow]softfail (~all)[/yellow]: accept but mark mail from unlisted sources", "yellow"
    elif qualifier == "+":
        return "[red]pass (+all)[/red]: allow ALL sources - SPF is effectively disabled!", "red"
    elif qualifier == "?":
        return "[yellow]neutral (?all)[/yellow]: no opinion on unlisted sources", "yellow"
    return f"[dim]{qualifier}all[/dim]", "dim"


def _spf_verdict(qualifier: str) -> str:
    """Return a colored verdict string for the SPF 'all' qualifier."""
    if qualifier == "-":
        return "[green]SPF: -all (strict)[/green]"
    elif qualifier == "~":
        return "[yellow]SPF: ~all (softfail)[/yellow]"
    elif qualifier == "+":
        return "[red]SPF: +all (OPEN - insecure!)[/red]"
    elif qualifier == "?":
        return "[yellow]SPF: ?all (neutral)[/yellow]"
    return "[dim]SPF: present[/dim]"
