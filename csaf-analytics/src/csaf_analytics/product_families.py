"""Group Oracle product names into families from an editable YAML file."""

from __future__ import annotations

import re
from pathlib import Path

from .common import Phase0Error

DEFAULT_FAMILIES_PATH = Path(__file__).with_name("rules") / "oracle-product-families.yaml"
FALLBACK_FAMILY = "Other Oracle products"


def load_family_rules(path: Path | None = None) -> list[tuple[str, list[str]]]:
    """Return ordered ``(family, [substring, ...])`` rules.

    Uses PyYAML when installed, otherwise a parser for the simple documented
    form, so the KEV report keeps working with the standard library alone.
    """
    source = path or DEFAULT_FAMILIES_PATH
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise Phase0Error(f"Cannot read product family rules {source}: {exc}") from exc
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        entries = _parse_simple(text)
    else:
        try:
            entries = (yaml.safe_load(text) or {}).get("families") or []
        except yaml.YAMLError as exc:
            raise Phase0Error(f"Invalid product family rules {source}: {exc}") from exc
    rules: list[tuple[str, list[str]]] = []
    for entry in entries:
        name = str(entry.get("name") or "").strip()
        match = [str(item).strip() for item in entry.get("match") or [] if str(item).strip()]
        if not name or not match:
            raise Phase0Error(f"Product family rule needs a name and match list: {entry}")
        rules.append((name, match))
    return rules


def _parse_simple(text: str) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped == "families:":
            continue
        if stripped.startswith("- name:"):
            entries.append({"name": stripped[len("- name:") :].strip(), "match": []})
        elif stripped.startswith("match:") and entries:
            body = re.fullmatch(r"match:\s*\[(.*)\]", stripped)
            if not body:
                raise Phase0Error(f"Unsupported match syntax: {stripped}")
            entries[-1]["match"] = [part.strip() for part in body.group(1).split(",")]
        else:
            raise Phase0Error(f"Unsupported product family rule line: {line}")
    return entries


def classify_product(product: str, rules: list[tuple[str, list[str]]]) -> str:
    lowered = product.casefold()
    for family, needles in rules:
        if any(needle.casefold() in lowered for needle in needles):
            return family
    return FALLBACK_FAMILY
