"""Rich terminal output -- replaces the old ANSI color classes.

Provides a BufferedOutput context manager so parallel modules can capture
their output and flush it as one atomic block (no interleaving).
Uses contextvars so concurrent asyncio tasks each get their own buffer.

Also collects structured ReportEntry objects alongside the terminal output,
enabling HTML report generation without any changes to module code.
"""

from __future__ import annotations

import io
import threading
from contextvars import ContextVar
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Generator

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

# The "real" console that writes to the terminal.
console = Console(highlight=False, force_terminal=True)

# Per-task buffer: each asyncio task (or thread) gets its own Console/StringIO
# when running inside a buffered() context.
_buf_console: ContextVar[Console | None] = ContextVar("_buf_console", default=None)

# Serialise flushing so two tasks never print at the same time.
_print_lock = threading.Lock()


def _active_console() -> Console:
    """Return the task-local buffered console, or the real one."""
    c = _buf_console.get()
    return c if c is not None else console


# ── Report data collection ────────────────────────────────────────────────

@dataclass
class ReportEntry:
    """A single line of output captured for the HTML report."""
    type: str          # header, info, success, warning, error, item,
                       # key_value, blank, table, banner, summary
    text: str = ""
    key: str = ""      # key_value entries
    value: str = ""    # key_value entries
    module: str = ""   # error entries
    indent: int = 0    # key_value entries
    rows: list = field(default_factory=list)   # table / summary entries
    title: str = ""    # table entries


# Global collector -- entries accumulate here during a run.
_report_entries: list[ReportEntry] = []
_report_lock = threading.Lock()

# Per-task entry buffer for parallel modules (mirrors _buf_console pattern).
_buf_entries: ContextVar[list[ReportEntry] | None] = ContextVar(
    "_buf_entries", default=None,
)


def _active_entries() -> list[ReportEntry]:
    """Return the task-local entry list, or the global one."""
    buf = _buf_entries.get()
    return buf if buf is not None else _report_entries


def _collect(entry: ReportEntry) -> None:
    """Append an entry to the active collector."""
    _active_entries().append(entry)


def get_report_entries() -> list[ReportEntry]:
    """Return a copy of all collected report entries (for report generation)."""
    return list(_report_entries)


def clear_report_entries() -> None:
    """Reset the collector for the next run."""
    _report_entries.clear()


# ── Buffered context manager ──────────────────────────────────────────────

@contextmanager
def buffered() -> Generator[None, None, None]:
    """Context manager that captures all output, then prints/collects atomically."""
    buf = io.StringIO()
    buf_con = Console(
        file=buf, highlight=False, force_terminal=True, width=console.width,
    )
    entry_buf: list[ReportEntry] = []

    token_con = _buf_console.set(buf_con)
    token_ent = _buf_entries.set(entry_buf)
    try:
        yield
    finally:
        _buf_console.reset(token_con)
        _buf_entries.reset(token_ent)
        # Flush console output atomically
        text = buf.getvalue()
        if text:
            with _print_lock:
                console.file.write(text)
                console.file.flush()
        # Flush collected entries atomically
        if entry_buf:
            with _report_lock:
                _report_entries.extend(entry_buf)


# ── Shorthand helpers used by modules ─────────────────────────────────────

def header(msg: str) -> None:
    _active_console().print(f"[bold cyan][*][/bold cyan] {msg}")
    _collect(ReportEntry(type="header", text=msg))

def info(msg: str) -> None:
    _active_console().print(f"[dim] |[/dim]  {msg}")
    _collect(ReportEntry(type="info", text=msg))

def success(msg: str) -> None:
    _active_console().print(f"[dim] |[/dim]  [green]{msg}[/green]")
    _collect(ReportEntry(type="success", text=msg))

def warning(msg: str) -> None:
    _active_console().print(f"[dim] |[/dim]  [yellow]{msg}[/yellow]")
    _collect(ReportEntry(type="warning", text=msg))

def error(module: str, msg: str) -> None:
    _active_console().print(f"[bold red][!] {module}:[/bold red] {msg}")
    _collect(ReportEntry(type="error", module=module, text=msg))

def item(msg: str) -> None:
    _active_console().print(f"[bold][+][/bold] {msg}")
    _collect(ReportEntry(type="item", text=msg))

def blank_pipe() -> None:
    _active_console().print("[dim] |[/dim]")
    _collect(ReportEntry(type="blank"))

def key_value(key: str, value: str, indent: int = 1) -> None:
    pad = "    " * indent
    _active_console().print(f"[dim] |[/dim] {pad}[bold]{key}:[/bold] {value}")
    _collect(ReportEntry(type="key_value", key=key, value=value, indent=indent))

def section_table(title: str, rows: list[tuple[str, str]], highlight_col: int | None = None) -> None:
    """Print a compact two-column table."""
    table = Table(title=title, box=box.SIMPLE_HEAVY, show_header=False, padding=(0, 2))
    table.add_column(style="bold")
    table.add_column()
    for k, v in rows:
        table.add_row(k, v)
    _active_console().print(table)
    _collect(ReportEntry(type="table", title=title, rows=list(rows)))

def banner() -> None:
    import sys
    from pathlib import Path
    logo_path = Path(__file__).resolve().parent.parent / "logo.txt"
    if logo_path.exists():
        logo = logo_path.read_text(encoding="utf-8").rstrip("\n")
    else:
        logo = "check2"
    # Print logo directly to stdout to avoid Rich's legacy Windows renderer
    # choking on box-drawing characters that cp1252 can't encode.
    try:
        sys.stdout.write(f"\n\033[36m{logo}\033[0m\n")
        sys.stdout.write("\033[2mIP & Domain Intelligence Tool\033[0m\n\n")
        sys.stdout.flush()
    except UnicodeEncodeError:
        # Absolute fallback: skip the fancy logo entirely
        sys.stdout.write("\ncheck2\n\n")
        sys.stdout.flush()
    _collect(ReportEntry(type="banner", text="check2"))


def run_summary(results: list[tuple[str, str, float]], elapsed: float) -> None:
    """Print a compact one-line-per-category summary at the end."""
    ok_modules = [(n, t) for n, s, t in results if s == "ok"]
    err_modules = [(n, s) for n, s, _ in results if s.startswith("error")]
    nokey = [n for n, s, _ in results if s == "no_key"]
    skipped = [n for n, s, _ in results if s == "skipped"]

    # Successful modules with timings
    if ok_modules:
        parts = [f"{n} [dim]({t:.1f}s)[/dim]" for n, t in ok_modules]
        console.print(f"[bold cyan][*][/bold cyan] Done: {', '.join(parts)}")

    # Errors
    if err_modules:
        parts = [f"[red]{n}[/red]" for n, _ in err_modules]
        console.print(f"[bold red][!][/bold red] Errors: {', '.join(parts)}")

    # No API key
    if nokey:
        console.print(f"[dim] |  No API key: {', '.join(nokey)}[/dim]")

    # Skipped
    if skipped:
        console.print(f"[dim] |  Skipped: {', '.join(skipped)}[/dim]")

    console.print(f"[bold cyan][*][/bold cyan] {len(ok_modules)} module(s) in {elapsed:.1f}s")

    # Collect summary data for the HTML report
    _collect(ReportEntry(
        type="summary", text="run_summary",
        rows=[(n, s, t) for n, s, t in results],
    ))
