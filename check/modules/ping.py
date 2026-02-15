"""Ping module - ICMP ping the target IP."""

from __future__ import annotations

import asyncio
import platform
import shutil

from check.modules.base import BaseModule
from check import output as out


class Ping(BaseModule):
    name = "Ping"
    description = "ICMP ping the target host"
    requires_ip = True

    async def run(self) -> None:
        out.header(f"Pinging {self.target.ip}")

        if not shutil.which("ping"):
            out.warning("ping command not found on this system")
            return

        system = platform.system().lower()
        if system == "windows":
            cmd = ["ping", "-n", "1", "-w", "3000", self.target.ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "3", self.target.ip]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)

        if proc.returncode == 0:
            # Extract the RTT line
            for line in stdout.decode(errors="replace").splitlines():
                line_l = line.lower()
                if "time=" in line_l or "time<" in line_l or "average" in line_l or "minimum" in line_l:
                    out.success(line.strip())
                    break
            else:
                out.success(f"{self.target.ip} is responding to ping")
        else:
            out.warning(f"{self.target.ip} is not responding to ping")

        out.blank_pipe()
