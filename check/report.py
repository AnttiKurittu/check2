"""HTML report generator - produces a self-contained dark-themed report."""

from __future__ import annotations

import html
import re
from datetime import datetime
from pathlib import Path

from check.output import ReportEntry


# ── Rich markup -> HTML conversion ────────────────────────────────────────

# Mapping of Rich tags to their HTML equivalents.
_TAG_MAP: dict[str, str] = {
    "[bold]": "<strong>", "[/bold]": "</strong>",
    "[dim]": '<span class="dim">', "[/dim]": "</span>",
    "[red]": '<span class="red">', "[/red]": "</span>",
    "[green]": '<span class="green">', "[/green]": "</span>",
    "[yellow]": '<span class="yellow">', "[/yellow]": "</span>",
    "[cyan]": '<span class="cyan">', "[/cyan]": "</span>",
    "[bold red]": '<strong class="red">', "[/bold red]": "</strong>",
    "[bold cyan]": '<strong class="cyan">', "[/bold cyan]": "</strong>",
    "[bold green]": '<strong class="green">', "[/bold green]": "</strong>",
    "[bold yellow]": '<strong class="yellow">', "[/bold yellow]": "</strong>",
    "[1m]": "<strong>", "[/1m]": "</strong>",
}

_TAG_PATTERN = re.compile(r"(\[[^\]]*\])")


def _rich_to_html(text: str) -> str:
    """Convert Rich markup to HTML, escaping plain text segments."""
    parts = _TAG_PATTERN.split(text)
    result: list[str] = []
    for part in parts:
        if part in _TAG_MAP:
            result.append(_TAG_MAP[part])
        elif _TAG_PATTERN.fullmatch(part):
            # Unknown Rich tag -- strip it
            pass
        else:
            result.append(html.escape(part))
    return "".join(result)


# ── Section grouping ──────────────────────────────────────────────────────

def _group_into_sections(
    entries: list[ReportEntry],
) -> tuple[list[ReportEntry], list[list[ReportEntry]]]:
    """Split entries into a preamble (before any header) and header-based sections."""
    preamble: list[ReportEntry] = []
    sections: list[list[ReportEntry]] = []
    current: list[ReportEntry] | None = None

    for entry in entries:
        if entry.type in ("banner", "summary"):
            continue  # handled separately
        if entry.type == "header":
            if current is not None:
                sections.append(current)
            current = [entry]
        elif current is not None:
            current.append(entry)
        else:
            preamble.append(entry)

    if current:
        sections.append(current)

    return preamble, sections


# ── HTML rendering helpers ────────────────────────────────────────────────

def _render_preamble(entries: list[ReportEntry]) -> str:
    """Render the pre-module info lines (API keys, target resolution)."""
    if not entries:
        return ""
    lines: list[str] = []
    for e in entries:
        if e.type == "blank":
            continue
        cls = e.type
        lines.append(f'<div class="line {cls}">{_rich_to_html(e.text)}</div>')
    return f'<div class="preamble">{"".join(lines)}</div>'


def _render_section(entries: list[ReportEntry]) -> str:
    """Render one section (starts with a header entry) as an HTML card."""
    if not entries:
        return ""

    header_entry = entries[0]
    title_html = _rich_to_html(header_entry.text)

    lines: list[str] = []
    for entry in entries[1:]:
        if entry.type == "blank":
            continue
        elif entry.type == "key_value":
            key_html = html.escape(entry.key)
            val_html = _rich_to_html(entry.value)
            lines.append(
                f'<div class="kv">'
                f'<span class="kv-key">{key_html}:</span> '
                f'<span class="kv-val">{val_html}</span>'
                f'</div>'
            )
        elif entry.type == "error":
            mod = html.escape(entry.module)
            msg = _rich_to_html(entry.text)
            lines.append(
                f'<div class="line error">'
                f'<strong class="red">{mod}:</strong> {msg}'
                f'</div>'
            )
        elif entry.type == "table":
            lines.append(_render_table(entry))
        else:
            css_cls = entry.type  # info, success, warning, item
            lines.append(
                f'<div class="line {css_cls}">{_rich_to_html(entry.text)}</div>'
            )

    content = "\n".join(lines)
    return f'<div class="section">\n<h3>{title_html}</h3>\n{content}\n</div>'


def _render_table(entry: ReportEntry) -> str:
    """Render a section_table entry as an HTML table."""
    title_html = html.escape(entry.title) if entry.title else ""
    rows_html: list[str] = []
    for k, v in entry.rows:
        rows_html.append(
            f"<tr><td class=\"kv-key\">{html.escape(str(k))}</td>"
            f"<td>{html.escape(str(v))}</td></tr>"
        )
    return (
        f'<table class="data-table">'
        f'{"<caption>" + title_html + "</caption>" if title_html else ""}'
        f'{"".join(rows_html)}</table>'
    )


def _render_summary(results: list[tuple[str, str, float]], elapsed: float) -> str:
    """Render the final module status summary table."""
    rows: list[str] = []
    for name, status, time_s in results:
        if status == "ok":
            badge = '<span class="badge green">OK</span>'
            detail = f"{time_s:.1f}s"
        elif status == "no_key":
            badge = '<span class="badge dim">NO KEY</span>'
            detail = "API key not configured"
        elif status == "skipped":
            badge = '<span class="badge dim">SKIPPED</span>'
            detail = "Prerequisites not met"
        else:
            badge = '<span class="badge red">ERROR</span>'
            detail = html.escape(status.removeprefix("error: "))

        rows.append(
            f"<tr><td>{html.escape(name)}</td>"
            f"<td>{badge}</td><td>{detail}</td></tr>"
        )

    return (
        '<div class="section summary-section">\n'
        '<h3>Module Summary</h3>\n'
        '<table class="summary-table">\n'
        "<tr><th>Module</th><th>Status</th><th>Details</th></tr>\n"
        f'{"".join(rows)}\n'
        "</table>\n"
        f'<div class="total">Completed in {elapsed:.1f}s</div>\n'
        "</div>"
    )


def _render_report_header(target_summary: str, timestamp: datetime) -> str:
    """Render the top section of the report with logo and target info."""
    ts = timestamp.strftime("%Y-%m-%d %H:%M:%S")
    return (
        '<div class="report-header">\n'
        '<h1>check2</h1>\n'
        '<p class="subtitle">IP &amp; Domain Intelligence Report</p>\n'
        f'<div class="meta">'
        f'<span>Target: <strong>{html.escape(target_summary)}</strong></span>'
        f'<span>Generated: {html.escape(ts)}</span>'
        f'</div>\n'
        '</div>'
    )


def _render_footer(timestamp: datetime) -> str:
    ts = timestamp.strftime("%Y-%m-%d %H:%M:%S")
    return (
        '<div class="report-footer">'
        f'Generated by check2 on {html.escape(ts)}'
        '</div>'
    )


# ── Main report generation ────────────────────────────────────────────────

def generate_report(
    entries: list[ReportEntry],
    target_summary: str,
    timestamp: datetime,
    results: list[tuple[str, str, float]],
    elapsed: float,
) -> str:
    """Generate a self-contained HTML report from collected entries."""
    preamble, sections = _group_into_sections(entries)

    body_parts = [
        _render_report_header(target_summary, timestamp),
        _render_preamble(preamble),
    ]
    for section_entries in sections:
        body_parts.append(_render_section(section_entries))

    body_parts.append(_render_summary(results, elapsed))
    body_parts.append(_render_footer(timestamp))

    return _HTML_TEMPLATE.format(
        title=f"check2 - {html.escape(target_summary)}",
        css=_INLINE_CSS,
        body="\n".join(body_parts),
    )


def save_report(
    entries: list[ReportEntry],
    target_summary: str,
    results: list[tuple[str, str, float]],
    elapsed: float,
    target_ip: str = "",
    target_domain: str = "",
    output_dir: Path | None = None,
) -> Path:
    """Generate and save the HTML report. Returns the file path."""
    now = datetime.now()
    html_content = generate_report(entries, target_summary, now, results, elapsed)

    if output_dir is None:
        output_dir = Path.cwd() / "reports"

    output_dir.mkdir(parents=True, exist_ok=True)

    # Prefer domain over IP for the filename label
    label = target_domain or target_ip or target_summary.split("/")[0].strip()
    safe_target = re.sub(r"[^\w\-.]", "_", label)
    filename = f"{now.strftime('%Y%m%d-%H%M%S')}-{safe_target}.html"
    filepath = output_dir / filename

    filepath.write_text(html_content, encoding="utf-8")

    # Update the index page
    ok_count = sum(1 for _, s, _ in results if s == "ok")
    err_count = sum(1 for _, s, _ in results if s.startswith("error"))
    _update_index(output_dir, filename, target_ip, target_domain, now,
                  len(results), ok_count, err_count, elapsed)

    return filepath


def _update_index(
    output_dir: Path,
    report_filename: str,
    target_ip: str,
    target_domain: str,
    timestamp: datetime,
    total_modules: int,
    ok_count: int,
    err_count: int,
    elapsed: float,
) -> None:
    """Create or update the reports/index.html with a link to the new report."""
    index_path = output_dir / "index.html"

    # Build the new table row
    ts_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
    domain_cell = html.escape(target_domain) if target_domain else '<span class="dim">-</span>'
    ip_cell = html.escape(target_ip) if target_ip else '<span class="dim">-</span>'
    status_parts: list[str] = []
    if ok_count:
        status_parts.append(f'<span class="green">{ok_count} OK</span>')
    if err_count:
        status_parts.append(f'<span class="red">{err_count} ERR</span>')
    no_key_count = total_modules - ok_count - err_count
    if no_key_count > 0:
        status_parts.append(f'<span class="dim">{no_key_count} skip</span>')
    status_cell = " / ".join(status_parts) if status_parts else "-"

    row = (
        f'<tr>'
        f'<td>{html.escape(ts_str)}</td>'
        f'<td>{domain_cell}</td>'
        f'<td>{ip_cell}</td>'
        f'<td><a href="{html.escape(report_filename)}">{html.escape(report_filename)}</a></td>'
        f'<td>{status_cell}</td>'
        f'<td>{elapsed:.1f}s</td>'
        f'</tr>'
    )

    if index_path.exists():
        content = index_path.read_text(encoding="utf-8")
        # Insert new row right after the marker
        content = content.replace("<!-- ROWS -->", f"<!-- ROWS -->\n{row}", 1)
    else:
        content = _INDEX_TEMPLATE.replace("<!-- ROWS -->", f"<!-- ROWS -->\n{row}", 1)

    index_path.write_text(content, encoding="utf-8")


# ── HTML template and CSS ─────────────────────────────────────────────────

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
{css}
</style>
</head>
<body>
{body}
</body>
</html>"""

_INLINE_CSS = """
:root {
    --bg: #0f0f1a;
    --bg-card: #161625;
    --bg-card-hover: #1c1c30;
    --text: #d4d4e0;
    --text-dim: #6e6e8a;
    --accent: #66d9ef;
    --green: #50c878;
    --yellow: #f0c040;
    --red: #e05050;
    --border: #2a2a40;
    --font-mono: 'Cascadia Code', 'Fira Code', 'Consolas', 'Monaco', monospace;
    --font-sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}

*, *::before, *::after { box-sizing: border-box; }

body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-mono);
    font-size: 13px;
    line-height: 1.65;
    max-width: 960px;
    margin: 0 auto;
    padding: 2rem 1.5rem;
}

/* ── Report header ─────────────────────────── */

.report-header {
    text-align: center;
    margin-bottom: 2rem;
    padding-bottom: 1.5rem;
    border-bottom: 1px solid var(--border);
}
.report-header h1 {
    font-family: var(--font-sans);
    font-size: 2rem;
    color: var(--accent);
    margin: 0 0 0.25rem 0;
    letter-spacing: 0.05em;
}
.report-header .subtitle {
    color: var(--text-dim);
    margin: 0 0 1rem 0;
    font-size: 0.9rem;
}
.report-header .meta {
    display: flex;
    justify-content: center;
    gap: 2rem;
    color: var(--text-dim);
    font-size: 0.85rem;
}
.report-header .meta strong {
    color: var(--text);
}

/* ── Preamble (pre-module info) ────────────── */

.preamble {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.75rem 1.25rem;
    margin-bottom: 1rem;
}
.preamble .line { padding: 0.15rem 0; }

/* ── Section cards ─────────────────────────── */

.section {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 1rem 1.5rem;
    margin: 0.75rem 0;
    transition: background 0.15s;
}
.section:hover {
    background: var(--bg-card-hover);
}
.section h3 {
    color: var(--accent);
    font-family: var(--font-sans);
    font-size: 0.95rem;
    font-weight: 600;
    border-bottom: 1px solid var(--border);
    padding-bottom: 0.5rem;
    margin: 0 0 0.75rem 0;
}

/* ── Line types ────────────────────────────── */

.line { padding: 0.15rem 0; }
.line.success { color: var(--green); }
.line.warning { color: var(--yellow); }
.line.error { color: var(--red); }
.line.item { font-weight: bold; }
.line.info { color: var(--text); }

/* ── Key-value pairs ───────────────────────── */

.kv {
    padding: 0.2rem 0;
    display: flex;
    gap: 0.5rem;
}
.kv-key {
    color: var(--accent);
    font-weight: 600;
    white-space: nowrap;
    min-width: 140px;
}
.kv-val { color: var(--text); word-break: break-all; }

/* ── Inline color classes ──────────────────── */

.red { color: var(--red); }
.green { color: var(--green); }
.yellow { color: var(--yellow); }
.cyan { color: var(--accent); }
.dim { color: var(--text-dim); }
strong { color: #fff; }
strong.red { color: var(--red); }
strong.green { color: var(--green); }
strong.yellow { color: var(--yellow); }
strong.cyan { color: var(--accent); }

/* ── Data tables ───────────────────────────── */

.data-table {
    width: 100%;
    border-collapse: collapse;
    margin: 0.5rem 0;
}
.data-table caption {
    text-align: left;
    font-weight: bold;
    color: var(--accent);
    padding-bottom: 0.25rem;
}
.data-table td {
    padding: 0.2rem 0.75rem 0.2rem 0;
    vertical-align: top;
}

/* ── Summary table ─────────────────────────── */

.summary-section { margin-top: 1.5rem; }

.summary-table {
    width: 100%;
    border-collapse: collapse;
}
.summary-table th {
    text-align: left;
    color: var(--text-dim);
    font-weight: 500;
    padding: 0.4rem 0.75rem 0.4rem 0;
    border-bottom: 1px solid var(--border);
    font-size: 0.85rem;
}
.summary-table td {
    padding: 0.35rem 0.75rem 0.35rem 0;
    border-bottom: 1px solid rgba(42, 42, 64, 0.5);
}
.badge {
    display: inline-block;
    padding: 0.1rem 0.5rem;
    border-radius: 3px;
    font-size: 0.75rem;
    font-weight: 600;
    letter-spacing: 0.03em;
}
.badge.green { background: rgba(80, 200, 120, 0.15); color: var(--green); }
.badge.red { background: rgba(224, 80, 80, 0.15); color: var(--red); }
.badge.dim { background: rgba(110, 110, 138, 0.12); color: var(--text-dim); }

.total {
    text-align: right;
    color: var(--text-dim);
    padding-top: 0.75rem;
    font-size: 0.85rem;
}

/* ── Footer ────────────────────────────────── */

.report-footer {
    text-align: center;
    color: var(--text-dim);
    font-size: 0.8rem;
    margin-top: 2rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border);
}

/* ── Print styles ──────────────────────────── */

@media print {
    body {
        background: #fff;
        color: #222;
        font-size: 11px;
        padding: 1rem;
    }
    .report-header h1 { color: #333; }
    .report-header .subtitle, .report-header .meta { color: #666; }
    .report-header .meta strong { color: #222; }
    .section, .preamble {
        background: #fafafa;
        border-color: #ddd;
        break-inside: avoid;
    }
    .section:hover { background: #fafafa; }
    .section h3 { color: #333; border-color: #ddd; }
    .kv-key { color: #333; }
    .line.success { color: #2a7a3a; }
    .line.warning { color: #8a6d10; }
    .line.error { color: #a03030; }
    .red { color: #a03030; }
    .green { color: #2a7a3a; }
    .yellow { color: #8a6d10; }
    .cyan { color: #1a6a7a; }
    .dim { color: #888; }
    strong { color: #222; }
    strong.red { color: #a03030; }
    strong.green { color: #2a7a3a; }
    strong.yellow { color: #8a6d10; }
    strong.cyan { color: #1a6a7a; }
    .badge.green { background: #e0f5e0; color: #2a7a3a; }
    .badge.red { background: #fde0e0; color: #a03030; }
    .badge.dim { background: #eee; color: #888; }
    .report-footer { border-color: #ddd; color: #888; }
}
"""

_INDEX_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>check2 - Report Index</title>
<style>
:root {
    --bg: #0f0f1a;
    --bg-card: #161625;
    --text: #d4d4e0;
    --text-dim: #6e6e8a;
    --accent: #66d9ef;
    --green: #50c878;
    --yellow: #f0c040;
    --red: #e05050;
    --border: #2a2a40;
    --font-mono: 'Cascadia Code', 'Fira Code', 'Consolas', 'Monaco', monospace;
    --font-sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}
*, *::before, *::after { box-sizing: border-box; }
body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-mono);
    font-size: 13px;
    line-height: 1.65;
    max-width: 1100px;
    margin: 0 auto;
    padding: 2rem 1.5rem;
}
h1 {
    font-family: var(--font-sans);
    color: var(--accent);
    font-size: 1.8rem;
    margin: 0 0 0.25rem 0;
    text-align: center;
    letter-spacing: 0.05em;
}
.subtitle {
    color: var(--text-dim);
    text-align: center;
    margin: 0 0 2rem 0;
    font-size: 0.9rem;
}
table {
    width: 100%;
    border-collapse: collapse;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
}
th {
    text-align: left;
    color: var(--text-dim);
    font-weight: 600;
    padding: 0.6rem 0.75rem;
    border-bottom: 1px solid var(--border);
    font-size: 0.85rem;
    background: rgba(42, 42, 64, 0.3);
}
td {
    padding: 0.45rem 0.75rem;
    border-bottom: 1px solid rgba(42, 42, 64, 0.4);
}
tr:hover td { background: rgba(42, 42, 64, 0.3); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.green { color: var(--green); }
.red { color: var(--red); }
.dim { color: var(--text-dim); }
.footer {
    text-align: center;
    color: var(--text-dim);
    font-size: 0.8rem;
    margin-top: 2rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border);
}
@media print {
    body { background: #fff; color: #222; }
    h1 { color: #333; }
    .subtitle { color: #666; }
    table { border-color: #ddd; background: #fafafa; }
    th { color: #555; border-color: #ddd; background: #f0f0f0; }
    td { border-color: #eee; }
    a { color: #1a6a7a; }
    .green { color: #2a7a3a; }
    .red { color: #a03030; }
    .dim { color: #888; }
    .footer { border-color: #ddd; color: #888; }
}
</style>
</head>
<body>
<h1>check2</h1>
<p class="subtitle">Report Index</p>
<table>
<tr>
<th>Timestamp</th>
<th>Domain</th>
<th>IP</th>
<th>Report</th>
<th>Status</th>
<th>Time</th>
</tr>
<!-- ROWS -->
</table>
<div class="footer">Generated by check2</div>
</body>
</html>"""
