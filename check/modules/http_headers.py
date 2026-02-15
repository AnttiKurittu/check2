"""HTTP Headers module - retrieves response headers from the target."""

from __future__ import annotations

import httpx

from check.modules.base import BaseModule
from check import output as out

INTERESTING_HEADERS = {
    "server", "x-powered-by", "x-aspnet-version", "x-frame-options",
    "content-security-policy", "strict-transport-security",
    "x-content-type-options", "x-xss-protection", "referrer-policy",
    "permissions-policy", "access-control-allow-origin", "set-cookie",
}


class HTTPHeaders(BaseModule):
    name = "HTTP Headers"
    description = "Fetch HTTP response headers"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain

        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}"
            out.header(f"Headers for {url}")
            try:
                async with httpx.AsyncClient(
                    timeout=self.settings.request_timeout,
                    follow_redirects=True,
                    verify=False,
                ) as client:
                    resp = await client.head(url)

                out.item(f"Status: [bold]{resp.status_code}[/bold]")

                security_present = []
                security_missing = []
                security_headers = {
                    "strict-transport-security": "HSTS",
                    "content-security-policy": "CSP",
                    "x-frame-options": "X-Frame-Options",
                    "x-content-type-options": "X-Content-Type-Options",
                    "referrer-policy": "Referrer-Policy",
                    "permissions-policy": "Permissions-Policy",
                }

                for key, value in resp.headers.items():
                    key_lower = key.lower()
                    if key_lower in INTERESTING_HEADERS:
                        out.key_value(key, value)
                    if key_lower in security_headers:
                        security_present.append(security_headers[key_lower])

                for header_key, label in security_headers.items():
                    if label not in security_present:
                        security_missing.append(label)

                if security_present:
                    out.info(f"[green]Security headers present:[/green] {', '.join(security_present)}")
                if security_missing:
                    out.info(f"[yellow]Security headers missing:[/yellow] {', '.join(security_missing)}")

            except httpx.ConnectError:
                out.warning(f"Could not connect to {url}")
            except Exception as exc:
                out.warning(f"{url}: {exc}")

        out.blank_pipe()
