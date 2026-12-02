"""Generate a standalone report of recently added Oracle-related CISA KEVs."""

from __future__ import annotations

import argparse
from .runtime import runtime_paths
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import statistics
import sys
import time
import urllib.parse
import uuid
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Mapping

from .common import Phase0Error, ProgressCallback, _emit
from .network import _http_bytes, _http_json
from .product_families import classify_product, load_family_rules
from .reporting.assets import render_template


ORACLE_CVE_MAP_URL = (
    "https://www.oracle.com/security-alerts/public-vuln-to-advisory-mapping.html"
)
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
NVD_BATCH_SIZE = 100
EPSS_BATCH_SIZE = 100
REPORT_SCHEMA_VERSION = 3
RECENT_WINDOW_DAYS = 90
YEAR_WINDOW_DAYS = 365
DEFAULT_EPSS_THRESHOLD = 0.9
USER_AGENT = "oracle-kev-report/1.0"
HTML_REPORT_FILENAME = "report-oracle-kev.html"
HTML_CHECKSUM_FILENAME = f"{HTML_REPORT_FILENAME}.cksum"
_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_PRODUCT_ID_PATTERN = re.compile(r"\s*\[(\d+)]\s*$")


class _OracleMapParser(HTMLParser):
    """Capture HTML tables while retaining links inside individual cells."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[dict[str, Any]]]] = []
        self.page_text: list[str] = []
        self._table_depth = 0
        self._rows: list[list[dict[str, Any]]] | None = None
        self._row: list[dict[str, Any]] | None = None
        self._cell: dict[str, Any] | None = None

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        attributes = dict(attrs)
        if tag == "table":
            if self._table_depth == 0:
                self._rows = []
            self._table_depth += 1
        elif tag == "tr" and self._table_depth == 1:
            self._row = []
        elif tag in {"td", "th"} and self._row is not None:
            self._cell = {"text": [], "links": []}
        elif tag == "a" and self._cell is not None and attributes.get("href"):
            self._cell["links"].append(attributes["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag in {"td", "th"} and self._cell is not None:
            assert self._row is not None
            self._cell["text"] = " ".join(
                " ".join(self._cell["text"]).split()
            )
            self._row.append(self._cell)
            self._cell = None
        elif tag == "tr" and self._row is not None:
            assert self._rows is not None
            if self._row:
                self._rows.append(self._row)
            self._row = None
        elif tag == "table" and self._table_depth:
            self._table_depth -= 1
            if self._table_depth == 0 and self._rows is not None:
                self.tables.append(self._rows)
                self._rows = None

    def handle_data(self, data: str) -> None:
        self.page_text.append(data)
        if self._cell is not None and data.strip():
            self._cell["text"].append(data)


def _decode_source(raw: bytes, label: str) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as utf8_error:
        try:
            return raw.decode("cp1252")
        except UnicodeDecodeError:
            raise Phase0Error(f"Unable to decode {label}: {utf8_error}") from utf8_error


def parse_oracle_cve_map(raw: bytes) -> tuple[dict[str, list[dict[str, str]]], str]:
    """Parse Oracle's CVE/product/advisory table into a CVE-indexed mapping."""
    parser = _OracleMapParser()
    parser.feed(_decode_source(raw, "Oracle CVE mapping"))
    target: list[list[dict[str, Any]]] | None = None
    for table in parser.tables:
        if not table:
            continue
        header = [str(cell["text"]).casefold() for cell in table[0]]
        if header[:3] == [
            "vulnerability identifier",
            "product [product id]",
            "advisory",
        ]:
            target = table
            break
    if target is None:
        raise Phase0Error("Oracle CVE mapping table was not found")

    result: dict[str, list[dict[str, str]]] = {}
    current_cve = ""
    for cells in target[1:]:
        if len(cells) >= 3 and _CVE_PATTERN.fullmatch(str(cells[0]["text"])):
            current_cve = str(cells[0]["text"]).upper()
            product_cell, advisory_cell = cells[1], cells[2]
        elif len(cells) >= 2 and current_cve:
            product_cell, advisory_cell = cells[0], cells[1]
        else:
            continue
        product = str(product_cell["text"])
        match = _PRODUCT_ID_PATTERN.search(product)
        product_id = match.group(1) if match else ""
        product_name = product[: match.start()].strip() if match else product
        links = advisory_cell.get("links") or []
        advisory_url = urllib.parse.urljoin(
            ORACLE_CVE_MAP_URL, str(links[0]) if links else ""
        )
        mapping = {
            "product": product_name,
            "product_id": product_id,
            "advisory": str(advisory_cell["text"]),
            "advisory_url": advisory_url,
        }
        if mapping not in result.setdefault(current_cve, []):
            result[current_cve].append(mapping)

    if not result:
        raise Phase0Error("Oracle CVE mapping table contained no CVE records")
    page_text = " ".join(" ".join(parser.page_text).split())
    update_match = re.search(
        r"updated to include the (.+?)(?:\.\s| maps CVEs)",
        page_text,
        re.IGNORECASE,
    )
    source_note = update_match.group(1).strip(" .,;") if update_match else ""
    return result, source_note


def parse_kev_catalog(raw: bytes) -> dict[str, Any]:
    """Validate the minimal CISA KEV fields required by this report."""
    try:
        payload = json.loads(_decode_source(raw, "CISA KEV catalog"))
    except json.JSONDecodeError as exc:
        raise Phase0Error(f"Invalid CISA KEV JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(
        payload.get("vulnerabilities"), list
    ):
        raise Phase0Error("CISA KEV catalog has an unexpected structure")
    return payload


def _parse_nvd_publication_dates(
    payloads: list[Any], requested_cves: set[str]
) -> dict[str, str]:
    values: dict[str, str] = {}
    for payload in payloads:
        if not isinstance(payload, dict) or not isinstance(
            payload.get("vulnerabilities"), list
        ):
            raise Phase0Error("NVD CVE response has an unexpected structure")
        for wrapper in payload["vulnerabilities"]:
            if not isinstance(wrapper, dict) or not isinstance(wrapper.get("cve"), dict):
                continue
            cve_item = wrapper["cve"]
            cve = str(cve_item.get("id") or "").upper()
            published = str(cve_item.get("published") or "")
            if cve not in requested_cves or not published:
                continue
            try:
                published_date = date.fromisoformat(published[:10])
            except ValueError:
                continue
            values[cve] = published_date.isoformat()
    return values


def _nvd_publication_dates(
    cves: list[str],
    *,
    timeout: float,
    retries: int,
    local_file: Path | None,
    api_key: str | None,
    progress: ProgressCallback | None,
) -> tuple[dict[str, str], str, str]:
    """Return NVD publication dates without making them a report prerequisite."""
    if not cves:
        return {}, "success", "no matched CVEs required NVD enrichment"
    try:
        payloads: list[Any] = []
        if local_file is not None:
            if not local_file.is_file():
                raise Phase0Error(f"NVD file does not exist: {local_file}")
            try:
                payloads.append(
                    json.loads(_decode_source(local_file.read_bytes(), "NVD file"))
                )
            except json.JSONDecodeError as exc:
                raise Phase0Error(f"Invalid NVD JSON: {exc}") from exc
            source_name = "local NVD file"
        else:
            batches = [
                cves[index : index + NVD_BATCH_SIZE]
                for index in range(0, len(cves), NVD_BATCH_SIZE)
            ]
            headers = {"apiKey": api_key} if api_key else None
            for batch_number, batch in enumerate(batches, start=1):
                query = urllib.parse.urlencode({"cveIds": ",".join(batch)})
                payloads.append(
                    _http_json(
                        f"{NVD_CVE_API_URL}?{query}",
                        timeout,
                        retries,
                        progress,
                        f"NVD publication dates {batch_number}/{len(batches)}",
                        extra_headers=headers,
                    )
                )
                if batch_number < len(batches):
                    time.sleep(0.7 if api_key else 6)
            source_name = f"NVD CVE API ({len(batches)} batch(es))"
        values = _parse_nvd_publication_dates(payloads, set(cves))
        return (
            values,
            "success",
            f"loaded publication dates for {len(values)}/{len(cves)} CVEs from "
            f"{source_name}",
        )
    except Exception as exc:
        return {}, "error", str(exc)


def _parse_epss_scores(
    payloads: list[Any], requested_cves: set[str]
) -> dict[str, dict[str, float]]:
    """Extract EPSS probability and percentile values for requested CVEs."""
    values: dict[str, dict[str, float]] = {}
    for payload in payloads:
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise Phase0Error("EPSS response has an unexpected structure")
        for item in payload["data"]:
            if not isinstance(item, dict):
                continue
            cve = str(item.get("cve") or "").upper()
            if cve not in requested_cves:
                continue
            try:
                epss = float(item["epss"])
            except (KeyError, TypeError, ValueError):
                continue
            score: dict[str, float] = {"epss": epss}
            try:
                score["percentile"] = float(item["percentile"])
            except (KeyError, TypeError, ValueError):
                pass
            values[cve] = score
    return values


def _epss_scores(
    cves: list[str],
    *,
    timeout: float,
    retries: int,
    local_file: Path | None,
    progress: ProgressCallback | None,
) -> tuple[dict[str, dict[str, float]], str, str]:
    """Return EPSS scores without making the KEV report depend on FIRST."""
    if not cves:
        return {}, "success", "no matched CVEs required EPSS enrichment"
    try:
        payloads: list[Any] = []
        if local_file is not None:
            if not local_file.is_file():
                raise Phase0Error(f"EPSS file does not exist: {local_file}")
            try:
                payloads.append(
                    json.loads(_decode_source(local_file.read_bytes(), "EPSS file"))
                )
            except json.JSONDecodeError as exc:
                raise Phase0Error(f"Invalid EPSS JSON: {exc}") from exc
            source_name = "local EPSS file"
        else:
            batches = [
                cves[index : index + EPSS_BATCH_SIZE]
                for index in range(0, len(cves), EPSS_BATCH_SIZE)
            ]
            for batch_number, batch in enumerate(batches, start=1):
                query = urllib.parse.urlencode({"cve": ",".join(batch)})
                payloads.append(
                    _http_json(
                        f"{EPSS_API_URL}?{query}",
                        timeout,
                        retries,
                        progress,
                        f"EPSS scores {batch_number}/{len(batches)}",
                    )
                )
            source_name = f"FIRST EPSS API ({len(batches)} batch(es))"
        values = _parse_epss_scores(payloads, set(cves))
        return (
            values,
            "success",
            f"loaded EPSS scores for {len(values)}/{len(cves)} CVEs from {source_name}",
        )
    except Exception as exc:
        return {}, "error", str(exc)


def select_by_epss(
    rows: list[dict[str, Any]], threshold: float | None
) -> list[dict[str, Any]]:
    """Keep in-window KEVs, plus older ones whose EPSS reaches ``threshold``."""
    selected = []
    for row in rows:
        epss = row.get("epss")
        if row.get("in_window", True):
            row["inclusion"] = "recent_kev"
        elif threshold is not None and epss is not None and epss >= threshold:
            row["inclusion"] = "high_epss"
        else:
            continue
        selected.append(row)
    return selected


TIER_ORDER = {"CRITICAL": 0, "HIGH": 1, "IMPORTANT": 2}
STALE_ADVISORY_DAYS = 730
_MONTHS = {
    name: number
    for number, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
         "nov", "dec"),
        start=1,
    )
}
_MONTH_NAMES = "jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec"
_TITLE_DATE = re.compile(
    rf"\b({_MONTH_NAMES})[a-z]*\.?\s+(20\d{{2}})", re.IGNORECASE
)
_URL_DATE = re.compile(
    rf"(?:cpu|cspu|alert)({_MONTH_NAMES})(20\d{{2}})", re.IGNORECASE
)


def advisory_date(title: str, url: str) -> date | None:
    """Best-effort month of an Oracle advisory from its title or URL."""
    for pattern, text in (
        (_TITLE_DATE, title),
        (_URL_DATE, url.rsplit("/", 1)[-1]),
    ):
        match = pattern.search(text)
        if match:
            return date(int(match.group(2)), _MONTHS[match.group(1).lower()], 1)
    return None


def add_risk_tiers(
    rows: list[dict[str, Any]],
    threshold: float | None = None,
    as_of: date | None = None,
) -> list[dict[str, Any]]:
    """Assign CRITICAL / HIGH / IMPORTANT and return rows ranked by risk.

    CRITICAL: added to KEV in the last 90 days, or ransomware-linked with a
    high EPSS.  HIGH: high EPSS or ransomware-linked.  IMPORTANT: other KEVs
    inside the report window.  Ties are ordered by EPSS, then KEV date.

    When ``as_of`` is given, a CRITICAL entry whose newest Oracle advisory is
    older than ``STALE_ADVISORY_DAYS`` is demoted to HIGH: Oracle shipped its fix
    long ago, so the global risk says little about current exposure.
    """
    high = DEFAULT_EPSS_THRESHOLD if threshold is None else threshold
    for row in rows:
        epss = row.get("epss")
        high_epss = epss is not None and epss >= high
        ransomware = str(row.get("ransomware", "")).casefold() == "known"
        recent = row["days_since_added"] <= RECENT_WINDOW_DAYS
        reasons = []
        if recent:
            reasons.append(f"Added to KEV {row['days_since_added']} days ago")
        if high_epss:
            reasons.append(f"EPSS {epss:.1%}")
        if ransomware:
            reasons.append("Ransomware campaign use")
        if recent or (ransomware and high_epss):
            tier = "CRITICAL"
        elif high_epss or ransomware:
            tier = "HIGH"
        else:
            tier = "IMPORTANT"
            reasons.append("In KEV, added within the report window")
        dates = [
            found
            for title, url in row.get("oracle_advisories", [])
            if (found := advisory_date(str(title), str(url)))
        ]
        latest = max(dates) if dates else None
        row["oracle_latest_advisory"] = latest.isoformat()[:7] if latest else None
        row["stale_advisory"] = False
        if (
            tier == "CRITICAL"
            and as_of is not None
            and latest is not None
            and (as_of - latest).days > STALE_ADVISORY_DAYS
        ):
            tier = "HIGH"
            row["stale_advisory"] = True
            reasons.append(
                f"Newest Oracle advisory is old ({latest:%b %Y}); likely patched"
            )
        row["risk_tier"] = tier
        row["risk_reasons"] = reasons
    # Stable passes: newest KEV first, then highest EPSS, then tier.
    ranked = sorted(rows, key=lambda row: row["date_added"], reverse=True)
    ranked.sort(key=lambda row: row.get("epss") or 0.0, reverse=True)
    ranked.sort(key=lambda row: TIER_ORDER[row["risk_tier"]])
    return ranked


def ledger_versions(ledger: Path) -> dict[tuple[str, str], str]:
    """Map ``(CVE, product)`` to its supported versions from the Oracle ledger."""
    if not ledger.is_file():
        raise Phase0Error(f"Ledger file does not exist: {ledger}")
    merged: dict[tuple[str, str], list[str]] = {}
    try:
        with sqlite3.connect(f"{ledger.resolve().as_uri()}?mode=ro", uri=True) as db:
            query = (
                "SELECT cve, product, supported_versions FROM cve_mapping "
                "ORDER BY cve, product, advisory_url"
            )
            for cve, product, versions in db.execute(query):
                tokens = merged.setdefault((str(cve).upper(), str(product)), [])
                for token in str(versions or "").split(","):
                    token = token.strip()
                    if token and token not in tokens:
                        tokens.append(token)
    except sqlite3.Error as exc:
        raise Phase0Error(f"Cannot read ledger {ledger}: {exc}") from exc
    return {key: ", ".join(tokens) for key, tokens in merged.items()}


def build_product_tree(
    rows: list[dict[str, Any]],
    versions: Mapping[tuple[str, str], str] | None,
    family_rules: list[tuple[str, list[str]]],
) -> list[dict[str, Any]]:
    """Group KEV rows as family -> product -> supported versions -> CVEs.

    ``rows`` must already be ranked by risk so CVEs stay in priority order.
    Families are ordered by their highest tier, then number of CVEs.
    """
    tiers = {row["cve"]: TIER_ORDER[row["risk_tier"]] for row in rows}
    families: dict[str, dict[str, dict[str, list[str]]]] = {}
    for row in rows:
        for product in row["oracle_products"]:
            family = classify_product(product, family_rules)
            version = (versions or {}).get((row["cve"], product), "")
            groups = families.setdefault(family, {}).setdefault(product, {})
            cves = groups.setdefault(version, [])
            if row["cve"] not in cves:
                cves.append(row["cve"])

    def best(cves: list[str]) -> int:
        return min(tiers[cve] for cve in cves)

    tree = []
    for family, products in families.items():
        product_nodes = []
        for product, groups in products.items():
            group_nodes = [
                {"versions": version, "cves": cves}
                for version, cves in sorted(
                    groups.items(), key=lambda item: (best(item[1]), item[0] == "", item[0])
                )
            ]
            product_nodes.append({"product": product, "groups": group_nodes})
        product_nodes.sort(
            key=lambda node: (
                min(best(g["cves"]) for g in node["groups"]),
                node["product"].casefold(),
            )
        )
        all_cves = {c for node in product_nodes for g in node["groups"] for c in g["cves"]}
        tree.append(
            {
                "family": family,
                "cve_count": len(all_cves),
                "products": product_nodes,
            }
        )
    tree.sort(
        key=lambda node: (
            min(
                best(g["cves"])
                for product in node["products"]
                for g in product["groups"]
            ),
            -node["cve_count"],
            node["family"].casefold(),
        )
    )
    return tree


def add_publication_lag(
    rows: list[dict[str, Any]], publication_dates: Mapping[str, str]
) -> None:
    """Add publication dates and publication-to-KEV elapsed days in place."""
    for row in rows:
        published_text = str(publication_dates.get(str(row["cve"])) or "")
        row["cve_published"] = published_text
        row["publication_to_kev_days"] = None
        if not published_text:
            continue
        try:
            published = date.fromisoformat(published_text)
            kev_added = date.fromisoformat(str(row["date_added"]))
        except ValueError:
            continue
        row["publication_to_kev_days"] = (kev_added - published).days


def add_epss_scores(
    rows: list[dict[str, Any]], scores: Mapping[str, Mapping[str, float]]
) -> None:
    """Add FIRST EPSS probability and percentile fields to KEV rows in place."""
    for row in rows:
        score = scores.get(str(row["cve"])) or {}
        row["epss"] = score.get("epss")
        row["epss_percentile"] = score.get("percentile")


def correlate_oracle_kevs(
    mappings: Mapping[str, list[dict[str, str]]],
    catalog: Mapping[str, Any],
    *,
    as_of: date,
    days: int = 365,
    include_older: bool = False,
) -> list[dict[str, Any]]:
    """Return Oracle-mapped KEVs added within the requested rolling window.

    With ``include_older`` the KEVs added before the window are returned too,
    flagged ``in_window=False``, so a later EPSS filter can retain them.
    """
    if days <= 0:
        raise Phase0Error("Report window must be greater than zero days")
    cutoff = as_of - timedelta(days=days)
    rows: list[dict[str, Any]] = []
    for item in catalog.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").upper()
        if cve not in mappings:
            continue
        try:
            added = date.fromisoformat(str(item.get("dateAdded") or ""))
        except ValueError:
            continue
        if added > as_of or (added < cutoff and not include_older):
            continue
        oracle_mappings = mappings[cve]
        rows.append(
            {
                "cve": cve,
                "date_added": added.isoformat(),
                "days_since_added": (as_of - added).days,
                "in_window": added >= cutoff,
                "vendor_project": str(item.get("vendorProject") or ""),
                "kev_product": str(item.get("product") or ""),
                "vulnerability_name": str(item.get("vulnerabilityName") or ""),
                "description": str(item.get("shortDescription") or ""),
                "ransomware": str(
                    item.get("knownRansomwareCampaignUse") or "Unknown"
                ),
                "notes": str(item.get("notes") or ""),
                "cwes": [str(value) for value in item.get("cwes") or []],
                "oracle_mappings": oracle_mappings,
                "oracle_products": sorted(
                    {mapping["product"] for mapping in oracle_mappings}
                ),
                "oracle_advisories": sorted(
                    {
                        (mapping["advisory"], mapping["advisory_url"])
                        for mapping in oracle_mappings
                    }
                ),
            }
        )
    return sorted(rows, key=lambda row: (row["date_added"], row["cve"]), reverse=True)


def build_report_data(
    rows: list[dict[str, Any]],
    catalog: Mapping[str, Any],
    *,
    as_of: date,
    days: int,
    generated_at: datetime,
    mapping_count: int,
    mapping_source_note: str,
    nvd_status: str,
    nvd_detail: str,
    epss_status: str,
    epss_detail: str,
    epss_threshold: float | None = None,
    product_tree: list[dict[str, Any]] | None = None,
    versions_available: bool = False,
) -> dict[str, Any]:
    products = sorted(
        {product for row in rows for product in row["oracle_products"]}
    )
    publication_lags = [
        row["publication_to_kev_days"]
        for row in rows
        if row.get("publication_to_kev_days") is not None
    ]
    median_lag = statistics.median(publication_lags) if publication_lags else None
    epss_scores = sum(row.get("epss") is not None for row in rows)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "title": "KEV/EPSS Exposure for Oracle Products",
        "generated_at": generated_at.isoformat().replace("+00:00", "Z"),
        "as_of": as_of.isoformat(),
        "window_days": days,
        "window_start": (as_of - timedelta(days=days)).isoformat(),
        "epss_inclusion_threshold": epss_threshold,
        "sources": {
            "oracle": {
                "url": ORACLE_CVE_MAP_URL,
                "mapped_cves": mapping_count,
                "coverage_note": mapping_source_note,
            },
            "cisa_kev": {
                "url": CISA_KEV_URL,
                "catalog_version": str(catalog.get("catalogVersion") or ""),
                "date_released": str(catalog.get("dateReleased") or ""),
                "catalog_count": len(catalog.get("vulnerabilities") or []),
            },
            "nvd": {
                "url": NVD_CVE_API_URL,
                "status": nvd_status,
                "detail": nvd_detail,
                "publication_dates": len(publication_lags),
            },
            "epss": {
                "url": EPSS_API_URL,
                "status": epss_status,
                "detail": epss_detail,
                "scores": epss_scores,
            },
        },
        "kpis": {
            "oracle_kevs": len(rows),
            "oracle_products": len(products),
            "added_last_90_days": sum(
                row["days_since_added"] <= RECENT_WINDOW_DAYS for row in rows
            ),
            "added_last_365_days": sum(
                row["days_since_added"] <= YEAR_WINDOW_DAYS for row in rows
            ),
            "critical": sum(row.get("risk_tier") == "CRITICAL" for row in rows),
            "high": sum(row.get("risk_tier") == "HIGH" for row in rows),
            "important": sum(row.get("risk_tier") == "IMPORTANT" for row in rows),
            "high_epss_older": sum(
                row.get("inclusion") == "high_epss" for row in rows
            ),
            "ransomware_known": sum(
                row["ransomware"].casefold() == "known" for row in rows
            ),
            "median_publication_to_kev_days": median_lag,
        },
        "products": products,
        "versions_available": versions_available,
        "product_tree": product_tree or [],
        "kevs": rows,
    }


def render_report_html(report: Mapping[str, Any]) -> str:
    """Render a self-contained report in the Phase 0 dashboard visual style."""
    title = html.escape(str(report.get("title") or "KEV/EPSS Exposure for Oracle Products"))
    new_90d = int((report.get("kpis") or {}).get("added_last_90_days") or 0)
    critical = int((report.get("kpis") or {}).get("critical") or 0)
    embedded_json = json.dumps(
        report, ensure_ascii=False, separators=(",", ":")
    ).replace("</", "<\\/").replace("\u2028", "\\u2028").replace(
        "\u2029", "\\u2029"
    )
    return render_template("oracle-kev.html", {'new_90d': str(new_90d), 'critical': str(critical), 'title': str(title), 'embedded_json': str(embedded_json), 'RECENT_WINDOW_DAYS': str(RECENT_WINDOW_DAYS), 'YEAR_WINDOW_DAYS': str(YEAR_WINDOW_DAYS)})


def _read_bytes(
    path: Path | None,
    url: str,
    *,
    timeout: float,
    retries: int,
    label: str,
    accept: str,
    progress: ProgressCallback | None,
) -> bytes:
    if path is not None:
        if not path.is_file():
            raise Phase0Error(f"{label} file does not exist: {path}")
        raw = path.read_bytes()
        _emit(progress, "INFO", f"Loaded {label}: {path} ({len(raw):,} bytes)")
        return raw
    return _http_bytes(
        url,
        timeout,
        retries,
        progress,
        label,
        accept=accept,
        extra_headers={"User-Agent": USER_AGENT},
    )


def generate_oracle_kev_report(
    output_root: Path,
    *,
    publish_dir: Path | None = None,
    days: int = 365,
    as_of: date | None = None,
    oracle_map_file: Path | None = None,
    kev_file: Path | None = None,
    nvd_file: Path | None = None,
    epss_file: Path | None = None,
    epss_threshold: float | None = DEFAULT_EPSS_THRESHOLD,
    ledger_file: Path | None = None,
    families_file: Path | None = None,
    timeout: float = 15,
    retries: int = 1,
    now: datetime | None = None,
    progress: ProgressCallback | None = None,
) -> Path:
    """Create a timestamped Oracle KEV HTML/JSON report bundle."""
    if timeout <= 0:
        raise Phase0Error("HTTP timeout must be greater than zero")
    if retries < 0:
        raise Phase0Error("Retry count cannot be negative")
    if days <= 0:
        raise Phase0Error("Report window must be greater than zero days")
    generated_at = now or datetime.now(timezone.utc)
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=timezone.utc)
    generated_at = generated_at.astimezone(timezone.utc)
    report_date = as_of or generated_at.date()
    _emit(progress, "INFO", "Starting Oracle KEV report generation")
    _emit(progress, "INFO", f"Report window: {days} days ending {report_date}")

    oracle_raw = _read_bytes(
        oracle_map_file,
        ORACLE_CVE_MAP_URL,
        timeout=timeout,
        retries=retries,
        label="Oracle CVE mapping",
        accept="text/html",
        progress=progress,
    )
    kev_raw = _read_bytes(
        kev_file,
        CISA_KEV_URL,
        timeout=timeout,
        retries=retries,
        label="CISA KEV catalog",
        accept="application/json",
        progress=progress,
    )
    mappings, source_note = parse_oracle_cve_map(oracle_raw)
    catalog = parse_kev_catalog(kev_raw)
    rows = correlate_oracle_kevs(
        mappings,
        catalog,
        as_of=report_date,
        days=days,
        include_older=epss_threshold is not None,
    )
    _emit(
        progress,
        "INFO",
        f"Matched {len(rows)} KEVs to {len(mappings):,} Oracle CVEs "
        f"({sum(r['in_window'] for r in rows)} inside the window)",
    )
    epss_scores, epss_status, epss_detail = _epss_scores(
        [str(row["cve"]) for row in rows],
        timeout=timeout,
        retries=retries,
        local_file=epss_file,
        progress=progress,
    )
    add_epss_scores(rows, epss_scores)
    _emit(progress, "INFO" if epss_status == "success" else "WARN", epss_detail)
    rows = select_by_epss(rows, epss_threshold)
    _emit(
        progress,
        "INFO",
        f"Kept {len(rows)} KEVs, including "
        f"{sum(r['inclusion'] == 'high_epss' for r in rows)} older with "
        f"EPSS >= {epss_threshold}",
    )
    publication_dates, nvd_status, nvd_detail = _nvd_publication_dates(
        [str(row["cve"]) for row in rows],
        timeout=timeout,
        retries=retries,
        local_file=nvd_file,
        api_key=os.environ.get("NVD_API_KEY"),
        progress=progress,
    )
    add_publication_lag(rows, publication_dates)
    _emit(progress, "INFO" if nvd_status == "success" else "WARN", nvd_detail)
    rows = add_risk_tiers(rows, epss_threshold, report_date)
    versions = ledger_versions(ledger_file) if ledger_file is not None else None
    if versions is None:
        _emit(progress, "WARN", "No --ledger: product view will not show versions")
    else:
        _emit(progress, "INFO", f"Loaded supported versions from {ledger_file}")
    product_tree = build_product_tree(rows, versions, load_family_rules(families_file))
    report = build_report_data(
        rows,
        catalog,
        as_of=report_date,
        days=days,
        generated_at=generated_at,
        mapping_count=len(mappings),
        mapping_source_note=source_note,
        nvd_status=nvd_status,
        nvd_detail=nvd_detail,
        epss_status=epss_status,
        epss_detail=epss_detail,
        epss_threshold=epss_threshold,
        product_tree=product_tree,
        versions_available=versions is not None,
    )

    output_root = output_root.expanduser()
    output_root.mkdir(parents=True, exist_ok=True)
    batch_id = generated_at.strftime("%Y%m%dT%H%M%SZ_ORACLE_KEV")
    target = output_root / "oracle-kev" / batch_id
    if target.exists():
        raise Phase0Error(f"Execution directory already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.parent / f".{batch_id}.tmp-{uuid.uuid4().hex}"
    temporary.mkdir()
    try:
        data_name = "oracle-kev-report-data.json"
        html_name = HTML_REPORT_FILENAME
        manifest_name = "manifest.json"
        data_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        html_text = render_report_html(report)
        (temporary / data_name).write_text(data_text, encoding="utf-8")
        (temporary / html_name).write_text(html_text, encoding="utf-8")
        manifest = {
            "batch_id": batch_id,
            "generated_at": report["generated_at"],
            "as_of": report["as_of"],
            "window_days": days,
            "oracle_kev_count": len(rows),
            "files": {
                "report_data": data_name,
                "report_html": html_name,
                "manifest": manifest_name,
            },
            "source_urls": {
                "oracle_cve_mapping": ORACLE_CVE_MAP_URL,
                "cisa_kev": CISA_KEV_URL,
                "nvd_cve_api": NVD_CVE_API_URL,
                "epss_api": EPSS_API_URL,
            },
            "source_hashes": {
                "oracle_cve_mapping": hashlib.sha256(oracle_raw).hexdigest(),
                "cisa_kev": hashlib.sha256(kev_raw).hexdigest(),
            },
        }
        (temporary / manifest_name).write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        temporary.rename(target)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    _emit(progress, "INFO", f"Oracle KEV report created: {target}")
    if publish_dir is not None:
        _publish_html_report(target / HTML_REPORT_FILENAME, publish_dir, progress)
    return target


def _publish_html_report(
    source: Path,
    publish_dir: Path,
    progress: ProgressCallback | None,
) -> Path:
    """Publish stable HTML and SHA-256 checksum files."""
    destination_dir = publish_dir.expanduser()
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / HTML_REPORT_FILENAME
    checksum_destination = destination_dir / HTML_CHECKSUM_FILENAME
    token = uuid.uuid4().hex
    temporary = destination_dir / f".{HTML_REPORT_FILENAME}.tmp-{token}"
    checksum_temporary = destination_dir / f".{HTML_CHECKSUM_FILENAME}.tmp-{token}"
    source_is_destination = source.resolve() == destination.resolve()
    try:
        if not source_is_destination:
            shutil.copyfile(source, temporary)
        checksum_temporary.write_text(
            f"{_sha256_file(source)}  {HTML_REPORT_FILENAME}\n",
            encoding="ascii",
        )
        if not source_is_destination:
            os.replace(temporary, destination)
        os.replace(checksum_temporary, checksum_destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        checksum_temporary.unlink(missing_ok=True)
        raise
    _emit(
        progress,
        "INFO",
        f"Oracle KEV HTML published: {destination}; checksum: {checksum_destination}",
    )
    return destination


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _console_progress(level: str, message: str) -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{timestamp}] {level:<5} {message}", file=sys.stderr, flush=True)


def _date_argument(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("date must use YYYY-MM-DD") from exc


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a report of recent CISA KEVs mapped to Oracle products"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=runtime_paths().reports,
        help="Parent directory for reports (default: var/output)",
    )
    parser.add_argument(
        "-d",
        "--publish-dir",
        type=Path,
        help=(
            "Publish report-oracle-kev.html and its SHA-256 .cksum file to "
            "this directory, overwriting existing copies"
        ),
    )
    parser.add_argument(
        "--days", type=int, default=365, help="Rolling window in days (default: 365)"
    )
    parser.add_argument(
        "--as-of", type=_date_argument, help="Window end date in YYYY-MM-DD"
    )
    parser.add_argument("--oracle-map-file", type=Path, help="Local Oracle mapping HTML")
    parser.add_argument(
        "--epss-threshold",
        type=float,
        default=DEFAULT_EPSS_THRESHOLD,
        help=(
            "Also include Oracle-mapped KEVs added before the window whose EPSS "
            f"is at least this value (default: {DEFAULT_EPSS_THRESHOLD})"
        ),
    )
    parser.add_argument(
        "--no-epss-inclusion",
        action="store_true",
        help="Disable the EPSS rule: only KEVs added inside the window are listed",
    )
    parser.add_argument(
        "--ledger",
        type=Path,
        help="Oracle CVE ledger SQLite; adds supported versions to the product view",
    )
    parser.add_argument(
        "--families-file",
        type=Path,
        help="YAML product-family rules (default: rules/oracle-product-families.yaml)",
    )
    parser.add_argument("--kev-file", type=Path, help="Local CISA KEV JSON")
    parser.add_argument("--nvd-file", type=Path, help="Local NVD CVE API JSON")
    parser.add_argument("--epss-file", type=Path, help="Local FIRST EPSS API JSON")
    parser.add_argument("--timeout", type=float, default=15, help="HTTP timeout seconds")
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--quiet", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        output = generate_oracle_kev_report(
            args.output_dir,
            publish_dir=args.publish_dir,
            days=args.days,
            as_of=args.as_of,
            oracle_map_file=args.oracle_map_file,
            kev_file=args.kev_file,
            nvd_file=args.nvd_file,
            epss_file=args.epss_file,
            epss_threshold=None if args.no_epss_inclusion else args.epss_threshold,
            ledger_file=args.ledger,
            families_file=args.families_file,
            timeout=args.timeout,
            retries=args.retries,
            progress=None if args.quiet else _console_progress,
        )
    except (Phase0Error, OSError) as exc:
        if args.quiet:
            print(f"error: {exc}", file=sys.stderr)
        else:
            _console_progress("ERROR", str(exc))
        return 1
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
