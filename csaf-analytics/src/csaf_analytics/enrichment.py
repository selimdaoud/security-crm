"""Dated EPSS, KEV and NVD observations."""

from __future__ import annotations

import csv
import gzip
import io
import time
import urllib.parse
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from .constants import (
    EPSS_CSV_URL,
    EPSS_GITHUB_URL,
    KEV_GITHUB_URL,
    KEV_URL,
    NVD_BATCH_SIZE,
    NVD_CVE_API_URL,
    NVD_REQUEST_INTERVAL,
)
from .common import (
    Phase0Error,
    ProgressCallback,
    _emit,
    _load_json_bytes,
)
from .network import (
    _http_bytes,
    _http_json,
)


def _epss_values(
    cves: list[str],
    timeout: float,
    retries: int,
    local_file: Path | None,
    progress: ProgressCallback | None,
    observed_date: str,
) -> tuple[dict[str, dict[str, Any]], str, str]:
    try:
        if local_file:
            raw = local_file.read_bytes()
            source_label = str(local_file)
        else:
            github_url = EPSS_GITHUB_URL.format(
                year=observed_date[:4], date=observed_date
            )
            try:
                raw = _http_bytes(
                    github_url,
                    timeout,
                    retries,
                    progress,
                    "FIRST EPSS GitHub daily CSV",
                    accept="text/csv, application/gzip, */*",
                )
                source_label = "FIRST EPSS GitHub daily CSV"
            except Exception as github_error:
                _emit(
                    progress,
                    "WARN",
                    "FIRST EPSS GitHub daily file unavailable; trying stable feed",
                )
                raw = _http_bytes(
                    EPSS_CSV_URL,
                    timeout,
                    0,
                    progress,
                    "FIRST EPSS stable daily CSV",
                    accept="text/csv, application/gzip, */*",
                )
                source_label = (
                    f"FIRST EPSS stable daily CSV; GitHub error: {github_error}"
                )

        values: dict[str, dict[str, Any]] = {}
        if raw.lstrip().startswith(b"{"):
            payload = _load_json_bytes(raw, source_label)
            if not isinstance(payload, dict):
                raise Phase0Error("EPSS response is not a JSON object")
            for item in payload.get("data") or []:
                if isinstance(item, dict) and item.get("cve"):
                    values[str(item["cve"]).upper()] = item
        else:
            if raw.startswith(b"\x1f\x8b"):
                raw = gzip.decompress(raw)
            text = raw.decode("utf-8-sig")
            data_lines = (line for line in io.StringIO(text) if not line.startswith("#"))
            wanted = set(cves)
            for item in csv.DictReader(data_lines):
                cve = str(item.get("cve") or "").upper()
                if cve in wanted:
                    values[cve] = item
        missing = sorted(set(cves) - set(values))
        match_message = f"matched {len(values):,}/{len(cves):,} requested CVEs"
        if missing:
            shown = ", ".join(missing[:10])
            remainder = len(missing) - min(len(missing), 10)
            match_message += f"; no score for: {shown}"
            if remainder:
                match_message += f" (+{remainder:,} more)"
        return values, "success", match_message
    except Exception as exc:
        return {}, "error", str(exc)


def _kev_values(
    timeout: float,
    retries: int,
    local_file: Path | None,
    progress: ProgressCallback | None,
) -> tuple[dict[str, dict[str, Any]], str, str]:
    try:
        if local_file:
            payload = _load_json_bytes(local_file.read_bytes(), str(local_file))
            source_name = "local CISA KEV file"
        else:
            try:
                payload = _http_json(
                    KEV_GITHUB_URL,
                    timeout,
                    retries,
                    progress,
                    "CISA KEV GitHub mirror",
                )
                source_name = "CISA KEV GitHub mirror"
            except Exception as github_error:
                _emit(
                    progress,
                    "WARN",
                    "CISA KEV GitHub mirror unavailable; trying cisa.gov",
                )
                payload = _http_json(
                    KEV_URL,
                    timeout,
                    0,
                    progress,
                    "CISA KEV canonical feed",
                )
                source_name = f"CISA KEV canonical feed; mirror error: {github_error}"
        if not isinstance(payload, dict):
            raise Phase0Error("KEV response is not a JSON object")
        values = {
            str(item["cveID"]).upper(): item
            for item in payload.get("vulnerabilities") or []
            if isinstance(item, dict) and item.get("cveID")
        }
        return values, "success", f"loaded {len(values):,} entries from {source_name}"
    except Exception as exc:
        return {}, "error", str(exc)


def _nvd_exploit_values(
    cves: list[str],
    timeout: float,
    retries: int,
    local_file: Path | None,
    api_key: str | None,
    progress: ProgressCallback | None,
    _request_json=None,
) -> tuple[dict[str, list[str]], str, str]:
    """Return NVD references tagged Exploit, keyed by CVE.

    An empty list is a successful negative observation, not proof that no public
    exploit exists outside NVD. The API key is sent only in the HTTP header.
    """
    try:
        payloads: list[Any] = []
        if local_file:
            payloads.append(_load_json_bytes(local_file.read_bytes(), str(local_file)))
            source_name = "local NVD file"
        else:
            if not api_key:
                return {}, "unavailable", "NVD_API_KEY is not configured"
            batches = [
                cves[index : index + NVD_BATCH_SIZE]
                for index in range(0, len(cves), NVD_BATCH_SIZE)
            ]
            headers = {"apiKey": api_key}
            for batch_number, batch in enumerate(batches, start=1):
                query = urllib.parse.urlencode({"cveIds": ",".join(batch)})
                payloads.append(
                    (_request_json or _http_json)(
                        f"{NVD_CVE_API_URL}?{query}",
                        timeout,
                        retries,
                        progress,
                        f"NVD CVE batch {batch_number}/{len(batches)}",
                        extra_headers=headers,
                    )
                )
                if batch_number < len(batches):
                    time.sleep(NVD_REQUEST_INTERVAL)
            source_name = f"NVD CVE API ({len(batches):,} batch(es))"

        values: dict[str, list[str]] = {cve: [] for cve in cves}
        returned_cves = 0
        for payload in payloads:
            if not isinstance(payload, dict):
                raise Phase0Error("NVD response is not a JSON object")
            vulnerabilities = payload.get("vulnerabilities") or []
            if not isinstance(vulnerabilities, list):
                raise Phase0Error("NVD vulnerabilities is not an array")
            for wrapper in vulnerabilities:
                if not isinstance(wrapper, dict):
                    continue
                cve_item = wrapper.get("cve")
                if not isinstance(cve_item, dict) or not cve_item.get("id"):
                    continue
                cve = str(cve_item["id"]).upper()
                if cve not in values:
                    continue
                returned_cves += 1
                urls = {
                    str(reference.get("url") or "").strip()
                    for reference in cve_item.get("references") or []
                    if isinstance(reference, dict)
                    and any(
                        str(tag).casefold() == "exploit"
                        for tag in reference.get("tags") or []
                    )
                    and str(reference.get("url") or "").strip()
                }
                values[cve] = sorted(urls, key=lambda url: (len(url), url))
        exploit_cves = sum(bool(urls) for urls in values.values())
        exploit_references = sum(len(urls) for urls in values.values())
        message = (
            f"checked {returned_cves:,}/{len(cves):,} CVEs from {source_name}; "
            f"found {exploit_references:,} Exploit-tagged reference(s) across "
            f"{exploit_cves:,} CVE(s)"
        )
        return values, "success", message
    except Exception as exc:
        return {}, "error", str(exc)


def build_enrichment(
    cves: Iterable[str],
    batch_id: str,
    observed_date: str,
    timeout: float,
    retries: int,
    offline: bool,
    epss_file: Path | None = None,
    kev_file: Path | None = None,
    nvd_file: Path | None = None,
    nvd_api_key: str | None = None,
    progress: ProgressCallback | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    cve_list = sorted(set(cves))
    if offline and not epss_file:
        epss, epss_status, epss_error = {}, "unavailable", "offline mode"
    else:
        epss, epss_status, epss_error = _epss_values(
            cve_list, timeout, retries, epss_file, progress, observed_date
        )
    if offline and not kev_file:
        kev, kev_status, kev_error = {}, "unavailable", "offline mode"
    else:
        kev, kev_status, kev_error = _kev_values(
            timeout, retries, kev_file, progress
        )
    if offline and not nvd_file:
        exploits, exploit_status, exploit_error = {}, "unavailable", "offline mode"
    else:
        exploits, exploit_status, exploit_error = _nvd_exploit_values(
            cve_list, timeout, retries, nvd_file, nvd_api_key, progress
        )

    rows: list[dict[str, Any]] = []
    for cve in cve_list:
        epss_item = epss.get(cve, {})
        kev_item = kev.get(cve, {})
        exploit_urls = exploits.get(cve, [])
        rows.append(
            {
                "batch_id": batch_id,
                "cve": cve,
                "observed_date": observed_date,
                "epss": epss_item.get("epss", ""),
                "epss_percentile": epss_item.get("percentile", ""),
                "kev": int(cve in kev) if kev_status == "success" else "",
                "kev_added": kev_item.get("dateAdded", ""),
                "kev_due": kev_item.get("dueDate", ""),
                "kev_ransomware": kev_item.get("knownRansomwareCampaignUse", ""),
                "public_exploits": len(exploit_urls)
                if exploit_status == "success"
                else "",
                "exploit_url": exploit_urls[0][:512] if exploit_urls else "",
                "epss_status": epss_status,
                "kev_status": kev_status,
                "exploit_status": exploit_status,
            }
        )
    statuses = {
        "epss": {"status": epss_status, "message": epss_error},
        "kev": {"status": kev_status, "message": kev_error},
        "public_exploits": {
            "status": exploit_status,
            "message": exploit_error,
        },
    }
    return rows, statuses
