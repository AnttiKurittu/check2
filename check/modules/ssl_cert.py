"""SSL Certificate module - retrieves and displays cert info using Python's ssl."""

from __future__ import annotations

import asyncio
import ssl
import socket
from datetime import datetime, timezone

from check.modules.base import BaseModule
from check import output as out


class SSLCert(BaseModule):
    name = "SSL Certificate"
    description = "Retrieve TLS certificate details"
    requires_domain = True

    async def run(self) -> None:
        domain = self.target.domain
        out.header(f"TLS certificate for {domain}")

        def _get_cert():
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(self.settings.request_timeout)
                s.connect((domain, 443))
                return s.getpeercert()

        try:
            cert = await asyncio.to_thread(_get_cert)
        except Exception as exc:
            out.warning(f"Could not retrieve certificate: {exc}")
            return

        # Subject
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))

        out.key_value("Subject CN", subject.get("commonName", "?"))
        out.key_value("Issuer", f"{issuer.get('organizationName', '?')} ({issuer.get('commonName', '?')})")

        # Validity
        not_before = cert.get("notBefore", "")
        not_after = cert.get("notAfter", "")
        out.key_value("Valid From", not_before)
        out.key_value("Valid Until", not_after)

        # Check expiration
        if not_after:
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry - datetime.now(timezone.utc)).days
                if days_left < 0:
                    out.key_value("Status", "[bold red]EXPIRED[/bold red]")
                elif days_left < 30:
                    out.key_value("Status", f"[yellow]Expires in {days_left} days[/yellow]")
                else:
                    out.key_value("Status", f"[green]Valid ({days_left} days remaining)[/green]")
            except ValueError:
                pass

        # SANs
        san_list = cert.get("subjectAltName", ())
        if san_list:
            sans = [v for _, v in san_list]
            if len(sans) <= 10:
                out.key_value("SANs", ", ".join(sans))
            else:
                out.key_value("SANs", f"{', '.join(sans[:10])} ... (+{len(sans) - 10} more)")

        # Serial & version
        out.key_value("Serial", str(cert.get("serialNumber", "?")))

        out.blank_pipe()
