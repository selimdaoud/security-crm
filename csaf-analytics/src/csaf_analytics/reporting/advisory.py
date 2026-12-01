"""Standalone advisory report rendering."""

from __future__ import annotations

from .assets import render_template
import html
import json
from collections.abc import Mapping
from typing import Any
from ..common import (
    format_report_timestamp,
)


def render_report_html(report: Mapping[str, Any]) -> str:
    """Render a standalone report whose sole data model is report-data JSON."""
    title = html.escape(
        str((report.get("advisory") or {}).get("title") or "CSAF Analytics Report")
    )
    generated_label = html.escape(format_report_timestamp(report.get("execution_started_at")))
    embedded_json = json.dumps(
        report, ensure_ascii=False, separators=(",", ":")
    ).replace("</", "<\\/").replace("\u2028", "\\u2028").replace(
        "\u2029", "\\u2029"
    )
    return render_template("advisory.html", {"title": title, "embedded_json": embedded_json, "generated_label": generated_label})
