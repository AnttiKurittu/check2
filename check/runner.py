"""Parallel async execution engine for checker modules."""

from __future__ import annotations

import asyncio
import time
from typing import Type

from check.config import Settings
from check.models import Target
from check.modules.base import BaseModule
from check import output as out


async def _run_one(module_cls: Type[BaseModule], target: Target,
                   settings: Settings,
                   *, buffer: bool = False) -> tuple[str, str, float]:
    """Run a single module, return (name, status, elapsed_seconds).

    When *buffer* is True the module's output is captured and flushed
    atomically so parallel modules don't interleave their lines.
    """
    mod = module_cls(target, settings)
    ok, reason = mod.can_run()
    if not ok:
        if "no API key" in reason:
            return mod.name, "no_key", 0.0
        return mod.name, "skipped", 0.0

    t0 = time.perf_counter()
    try:
        if buffer:
            with out.buffered():
                await mod.run()
        else:
            await mod.run()
        elapsed = time.perf_counter() - t0
        return mod.name, "ok", elapsed
    except Exception as exc:
        elapsed = time.perf_counter() - t0
        out.error(mod.name, str(exc))
        return mod.name, f"error: {exc}", elapsed


async def run_modules(
    module_classes: list[Type[BaseModule]],
    target: Target,
    settings: Settings,
    *,
    sequential_names: set[str] | None = None,
) -> list[tuple[str, str, float]]:
    """Run modules -- parallelise API calls, keep probes sequential.

    Modules whose ``name`` is in *sequential_names* (e.g. Ping, PortScan)
    run one-by-one before the parallel batch so their output isn't interleaved.
    Parallel modules buffer their output and flush it atomically.
    """
    if sequential_names is None:
        sequential_names = {"Ping", "Port Scan", "HTTP Headers"}

    seq = [m for m in module_classes if m.name in sequential_names]
    par = [m for m in module_classes if m.name not in sequential_names]

    results: list[tuple[str, str, float]] = []

    # Sequential probes first (no buffering needed)
    for cls in seq:
        results.append(await _run_one(cls, target, settings, buffer=False))

    # Parallel API lookups (buffered so output doesn't interleave)
    if par:
        par_results = await asyncio.gather(
            *[_run_one(cls, target, settings, buffer=True) for cls in par]
        )
        results.extend(par_results)

    return results
