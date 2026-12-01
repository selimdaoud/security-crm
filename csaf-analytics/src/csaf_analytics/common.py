"""Shared validation, timestamps and progress helpers."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Callable


class Phase0Error(RuntimeError):
    """Raised for an invalid source document or unsafe output operation."""


ProgressCallback = Callable[[str, str], None]


def _emit(progress: ProgressCallback | None, level: str, message: str) -> None:
    if progress is not None:
        progress(level, message)


def _load_json_bytes(
    raw: bytes,
    label: str,
    progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as utf8_error:
        try:
            text = raw.decode("cp1252")
        except UnicodeDecodeError:
            raise Phase0Error(f"Invalid JSON in {label}: {utf8_error}") from utf8_error
        _emit(
            progress,
            "WARN",
            "CSAF source is not valid UTF-8; decoded as Windows-1252 "
            f"for compatibility (invalid byte at offset {utf8_error.start})",
        )
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise Phase0Error(f"Invalid JSON in {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise Phase0Error(f"Expected a JSON object in {label}")
    return value


def _safe_component(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    cleaned = cleaned.strip("._-")
    return cleaned[:120] or "advisory"


def _iso_date(value: Any) -> str:
    if not value:
        return ""
    text = str(value).strip()
    match = re.match(r"^(\d{4}-\d{2}-\d{2})", text)
    return match.group(1) if match else ""


def format_report_timestamp(value: Any) -> str:
    """Show the saved generation time, never the browser's current time."""
    if not value:
        return "Not recorded"
    try:
        timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return "Not recorded"
