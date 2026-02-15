"""JSON output - converts structured ReportEntry data to machine-readable JSON."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from check.models import Target
from check.output import ReportEntry


def _strip_rich(text: str) -> str:
    """Remove Rich markup tags from a string."""
    return re.sub(r"\[[^\]]*\]", "", text)


def _entries_to_sections(entries: list[ReportEntry]) -> list[dict]:
    """Convert ReportEntry list into a structured list of sections.

    Each section starts with a 'header' entry and contains all entries
    until the next header.  Pre-header entries go into a 'preamble' section.
    """
    sections: list[dict] = []
    current: dict | None = None

    for entry in entries:
        if entry.type in ("banner", "summary"):
            continue

        if entry.type == "header":
            if current is not None:
                sections.append(current)
            current = {
                "title": _strip_rich(entry.text),
                "entries": [],
            }
            continue

        item = _entry_to_dict(entry)
        if item is None:
            continue

        if current is not None:
            current["entries"].append(item)
        else:
            # Pre-header entries -> preamble section
            current = {"title": "preamble", "entries": [item]}

    if current is not None:
        sections.append(current)

    return sections


def _entry_to_dict(entry: ReportEntry) -> dict | None:
    """Convert a single ReportEntry to a JSON-friendly dict."""
    if entry.type == "blank":
        return None

    if entry.type == "key_value":
        return {
            "type": "key_value",
            "key": entry.key,
            "value": _strip_rich(entry.value),
        }

    if entry.type == "error":
        return {
            "type": "error",
            "module": entry.module,
            "message": _strip_rich(entry.text),
        }

    if entry.type == "table":
        return {
            "type": "table",
            "title": entry.title,
            "rows": [
                {"key": str(k), "value": str(v)} for k, v in entry.rows
            ],
        }

    # info, success, warning, item
    return {
        "type": entry.type,
        "text": _strip_rich(entry.text),
    }


def build_json(
    entries: list[ReportEntry],
    target: Target,
    results: list[tuple[str, str, float]],
    elapsed: float,
    report_path: str | None = None,
) -> str:
    """Build the full JSON output document."""
    now = datetime.now(timezone.utc)

    doc: dict = {
        "version": "1",
        "timestamp": now.isoformat(),
        "target": {
            "raw": target.raw,
            "ip": target.ip or None,
            "domain": target.domain or None,
            "summary": target.summary,
            "is_private": target.is_private,
        },
        "modules": [],
        "sections": _entries_to_sections(entries),
        "elapsed_seconds": round(elapsed, 2),
    }

    # Module results
    for name, status, time_s in results:
        mod_entry: dict = {
            "name": name,
            "status": "ok" if status == "ok" else status,
            "elapsed_seconds": round(time_s, 2),
        }
        if status.startswith("error:"):
            mod_entry["status"] = "error"
            mod_entry["error"] = status.removeprefix("error: ")
        doc["modules"].append(mod_entry)

    if report_path:
        doc["report_path"] = report_path

    return json.dumps(doc, indent=2, ensure_ascii=False)
