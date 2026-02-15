"""Security Headers module - analyses HTTP security headers with ELI5 explanations."""

from __future__ import annotations

import re

import httpx

from check.modules.base import BaseModule
from check import output as out


# ── Header definitions are at the bottom of the file (after verdict functions) ──


# ── Verdict functions for each header ────────────────────────────────────

def _hsts_verdict(value: str) -> tuple[str, str]:
    """Evaluate Strict-Transport-Security value. Returns (verdict, color)."""
    val = value.lower()
    parts = []
    if "includesubdomains" in val:
        parts.append("includes subdomains")
    if "preload" in val:
        parts.append("preload enabled")
    m = re.search(r"max-age=(\d+)", val)
    if m:
        age = int(m.group(1))
        days = age // 86400
        if age < 2592000:  # < 30 days
            return f"max-age too short ({days}d) - should be at least 1 year", "yellow"
        parts.insert(0, f"max-age {days} days")
    verdict = "; ".join(parts) if parts else value
    return verdict, "green"


def _csp_verdict(value: str) -> tuple[str, str]:
    """Evaluate Content-Security-Policy value."""
    val = value.lower()
    issues: list[str] = []
    good: list[str] = []

    if "'unsafe-inline'" in val:
        issues.append("allows inline scripts (unsafe-inline)")
    if "'unsafe-eval'" in val:
        issues.append("allows eval() (unsafe-eval)")
    if "default-src" in val:
        good.append("default-src set")
    if "script-src" in val:
        good.append("script-src set")
    if "upgrade-insecure-requests" in val:
        good.append("upgrades HTTP resources")

    if issues:
        return "; ".join(issues), "yellow"
    if good:
        return "; ".join(good), "green"
    return "present", "green"


def _xfo_verdict(value: str) -> tuple[str, str]:
    """Evaluate X-Frame-Options value."""
    val = value.upper().strip()
    if val == "DENY":
        return "DENY - page cannot be framed at all", "green"
    elif val == "SAMEORIGIN":
        return "SAMEORIGIN - only same-site framing allowed", "green"
    elif val.startswith("ALLOW-FROM"):
        return f"allows framing from specific origin", "yellow"
    return value, "green"


def _xcto_verdict(value: str) -> tuple[str, str]:
    """Evaluate X-Content-Type-Options value."""
    if value.strip().lower() == "nosniff":
        return "nosniff - MIME type sniffing blocked", "green"
    return value, "yellow"


def _referrer_verdict(value: str) -> tuple[str, str]:
    """Evaluate Referrer-Policy value."""
    val = value.strip().lower()
    strict = {"no-referrer", "same-origin", "strict-origin",
              "strict-origin-when-cross-origin"}
    if val in strict:
        return f"{val} - good privacy protection", "green"
    elif val == "no-referrer-when-downgrade":
        return "no-referrer-when-downgrade - leaks URL on HTTPS->HTTPS navigation", "yellow"
    elif val in ("origin", "origin-when-cross-origin"):
        return f"{val} - shares origin but not full path", "yellow"
    elif val == "unsafe-url":
        return "unsafe-url - leaks full URL to all destinations", "red"
    return value, "dim"


def _permissions_verdict(value: str) -> tuple[str, str]:
    """Evaluate Permissions-Policy value."""
    val = value.lower()
    denied = val.count("=()")
    allowed = val.count("=*") + val.count("self")
    if denied > 0 and allowed == 0:
        return f"restrictive ({denied} features blocked)", "green"
    elif denied > allowed:
        return f"mostly restrictive ({denied} blocked, {allowed} allowed)", "green"
    elif allowed > 0:
        return f"{allowed} features broadly allowed, {denied} blocked", "yellow"
    return "present", "green"


def _xss_verdict(value: str) -> tuple[str, str]:
    """Evaluate X-XSS-Protection value."""
    val = value.strip()
    if val.startswith("1"):
        if "mode=block" in val.lower():
            return "enabled, mode=block", "green"
        return "enabled (consider adding mode=block)", "yellow"
    elif val == "0":
        return "explicitly disabled (fine if CSP is present)", "dim"
    return value, "dim"


# ── Build the header list now that all verdict functions exist ────────────

_HEADERS = [
    {
        "name": "Strict-Transport-Security",
        "what": "Forces browsers to only connect over HTTPS, even if someone types http://",
        "missing": "Visitors can be tricked into using unencrypted HTTP connections",
        "good": _hsts_verdict,
    },
    {
        "name": "Content-Security-Policy",
        "what": "Controls which scripts, styles and resources the page is allowed to load",
        "missing": "The page is more vulnerable to cross-site scripting (XSS) attacks",
        "good": _csp_verdict,
    },
    {
        "name": "X-Frame-Options",
        "what": "Prevents other websites from embedding this page in an iframe",
        "missing": "Attackers can overlay invisible iframes to trick users into clicking (clickjacking)",
        "good": _xfo_verdict,
    },
    {
        "name": "X-Content-Type-Options",
        "what": "Tells browsers to trust the declared content type and not try to guess it",
        "missing": "Browsers might misinterpret files as scripts, enabling injection attacks",
        "good": _xcto_verdict,
    },
    {
        "name": "Referrer-Policy",
        "what": "Controls how much URL information is shared when users click links to other sites",
        "missing": "Full page URLs (potentially with sensitive data) may leak to other sites",
        "good": _referrer_verdict,
    },
    {
        "name": "Permissions-Policy",
        "what": "Restricts which browser features (camera, mic, location) the page can use",
        "missing": "Embedded content could access sensitive browser features without restriction",
        "good": _permissions_verdict,
    },
    {
        "name": "X-XSS-Protection",
        "what": "Legacy XSS filter built into older browsers (superseded by CSP)",
        "missing": "Not a concern if Content-Security-Policy is present",
        "good": _xss_verdict,
    },
]


# ── The module itself ────────────────────────────────────────────────────

class SecurityHeaders(BaseModule):
    name = "Security Headers"
    description = "Analyse HTTP security headers with explanations"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"Security header analysis for {domain}")
        out.blank_pipe()

        # Fetch headers from HTTPS first, fall back to HTTP
        headers = await self._fetch_headers(domain)
        if headers is None:
            return

        present_count = 0
        missing_count = 0
        verdicts: list[str] = []

        for hdef in _HEADERS:
            name = hdef["name"]
            value = headers.get(name.lower())

            if value:
                present_count += 1
                verdict_text, color = hdef["good"](value)
                out.success(f"[bold]{name}[/bold]")
                out.info(f"    What: {hdef['what']}")
                out.info(f"    Value: [dim]{_truncate(value, 120)}[/dim]")
                out.info(f"    Verdict: [{color}]{verdict_text}[/{color}]")
            else:
                # X-XSS-Protection missing is fine if CSP is present
                if name == "X-XSS-Protection" and headers.get("content-security-policy"):
                    out.info(f"[dim]{name}[/dim]")
                    out.info(f"    What: {hdef['what']}")
                    out.info(f"    [dim]Not set (not needed - CSP is present)[/dim]")
                else:
                    missing_count += 1
                    out.warning(f"[bold]{name}[/bold]  -  missing")
                    out.info(f"    What: {hdef['what']}")
                    out.info(f"    Risk: [yellow]{hdef['missing']}[/yellow]")

            out.blank_pipe()

        # Additional interesting headers worth noting
        self._check_server_disclosure(headers)

        # Summary
        out.header("Security headers summary")
        total = len(_HEADERS)
        # Don't count X-XSS-Protection as missing if CSP covers it
        effective_missing = missing_count
        score_present = present_count

        if score_present >= total - 1:
            grade = "[green]Excellent[/green]"
        elif score_present >= total - 2:
            grade = "[green]Good[/green]"
        elif score_present >= total - 3:
            grade = "[yellow]Fair[/yellow]"
        else:
            grade = "[red]Poor[/red]"

        out.info(f"  {grade} - {present_count}/{total} security headers present")
        if missing_count > 0:
            out.info(f"  [yellow]{missing_count} header(s) missing[/yellow]")
        out.blank_pipe()

    async def _fetch_headers(self, domain: str) -> dict[str, str] | None:
        """Fetch response headers, trying HTTPS then HTTP."""
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}"
            try:
                async with httpx.AsyncClient(
                    timeout=self.settings.request_timeout,
                    follow_redirects=True,
                    verify=False,
                ) as client:
                    resp = await client.get(url)

                out.info(f"Fetched [bold]{url}[/bold] -> {resp.status_code}")

                # Build a lowercase-key dict for easy lookup
                return {k.lower(): v for k, v in resp.headers.items()}

            except httpx.ConnectError:
                if scheme == "https":
                    continue  # try HTTP
                out.warning(f"Could not connect to {domain}")
                return None
            except Exception as exc:
                if scheme == "https":
                    continue
                out.warning(f"Request failed: {exc}")
                return None

        out.warning(f"Could not connect to {domain} on HTTPS or HTTP")
        return None

    def _check_server_disclosure(self, headers: dict[str, str]) -> None:
        """Flag headers that leak server/technology information."""
        disclosure_headers = {
            "server": "Server software",
            "x-powered-by": "Backend framework",
            "x-aspnet-version": "ASP.NET version",
            "x-generator": "Site generator",
        }
        found_any = False
        for hdr, label in disclosure_headers.items():
            val = headers.get(hdr)
            if val:
                if not found_any:
                    out.header("Information disclosure")
                    out.info("  These headers reveal technology details that could help attackers:")
                    found_any = True
                out.info(f"    [yellow]{label}:[/yellow] [bold]{val}[/bold]")

        if found_any:
            out.blank_pipe()


def _truncate(text: str, max_len: int) -> str:
    """Truncate text and add ellipsis if needed."""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "..."
