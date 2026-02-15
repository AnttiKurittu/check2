"""Port scan module - scans common ports using async sockets."""

from __future__ import annotations

import asyncio
import socket

from check.modules.base import BaseModule
from check import output as out

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


class PortScan(BaseModule):
    name = "Port Scan"
    description = "Scan common TCP ports"
    requires_ip = True

    async def run(self) -> None:
        out.header(f"Scanning {len(COMMON_PORTS)} common ports on {self.target.ip}")

        sem = asyncio.Semaphore(20)
        results: list[tuple[int, str, bool]] = []

        async def _check(port: int, svc: str) -> None:
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(self.target.ip, port),
                        timeout=3,
                    )
                    writer.close()
                    await writer.wait_closed()
                    results.append((port, svc, True))
                except (OSError, asyncio.TimeoutError):
                    results.append((port, svc, False))

        await asyncio.gather(*[_check(p, s) for p, s in COMMON_PORTS.items()])

        results.sort(key=lambda x: x[0])
        open_count = 0
        for port, svc, is_open in results:
            if is_open:
                open_count += 1
                out.success(f"[bold]{port:>5}/tcp[/bold]  {svc:<12}  open")
            else:
                out.info(f"[dim]{port:>5}/tcp  {svc:<12}  closed[/dim]")

        out.item(f"{open_count} open / {len(COMMON_PORTS) - open_count} closed")
        out.blank_pipe()
