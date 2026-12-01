"""Phase 0 bundle orchestration and compatibility API."""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import html
import io
import json
import multiprocessing
import os
import re
import shutil
import sys
import time
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterable, Mapping
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from .runtime import runtime_paths
from .constants import (
    AFFECTED_STATUSES,
    BUNDLE_FORMAT_VERSION,
    ENRICHMENT_COLUMNS,
    EPSS_CSV_URL,
    EPSS_GITHUB_URL,
    FINDING_COLUMNS,
    GENERATED_ARTIFACT_FILENAMES,
    HIGH_EPSS_PERCENTILE,
    KEV_GITHUB_URL,
    KEV_URL,
    NVD_BATCH_SIZE,
    NVD_CVE_API_URL,
    NVD_REQUEST_INTERVAL,
    P1_EPSS_THRESHOLD,
    PRIORITIZATION_VERSION,
    REPORT_SCHEMA_VERSION,
    STATUS_PRECEDENCE,
    USER_AGENT,
)
from .common import (
    Phase0Error,
    ProgressCallback,
    _emit,
    _iso_date,
    _load_json_bytes,
    _safe_component,
    format_report_timestamp,
)
from .network import (
    _display_source,
    _http_bytes,
    _http_json,
    _https_url,
    _open_url_with_deadline,
    _read_source,
    _report_filename,
    _source_filename_from_url,
    _urlopen_worker,
    _validate_source_filename,
)
from .extraction import (
    _component_values,
    _cvss_map,
    _description,
    _description_cvss,
    _extract_groups,
    _extract_products,
    _flag_map,
    _product_description,
    _product_descriptions,
    _remediation_map,
    _status_map,
    _target_products,
    _tracking_metadata,
    _vector_parts,
    _walk_product_branches,
    extract_findings,
)
from .enrichment import (
    _epss_values,
    _kev_values,
    _nvd_exploit_values,
    build_enrichment,
)
from .report_model import (
    _business_priority,
    _decision_tier,
    _integer_or_none,
    _number_or_none,
    build_report_data,
)
from .reporting.advisory import (
    render_report_html,
)


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def generate_phase0(
    source: str,
    output_root: Path,
    *,
    offline: bool = False,
    timeout: float = 30,
    retries: int = 1,
    epss_file: Path | None = None,
    kev_file: Path | None = None,
    nvd_file: Path | None = None,
    nvd_api_key: str | None = None,
    html_report: bool = True,
    now: datetime | None = None,
    progress: ProgressCallback | None = None,
) -> Path:
    if timeout <= 0:
        raise Phase0Error("HTTP timeout must be greater than zero")
    if retries < 0:
        raise Phase0Error("Retry count cannot be negative")
    monotonic_start = time.monotonic()
    started = now or datetime.now(timezone.utc)
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    started = started.astimezone(timezone.utc)
    timestamp = started.strftime("%Y%m%dT%H%M%SZ")
    observed_date = started.date().isoformat()

    _emit(progress, "INFO", "Starting CSAF Phase 0 execution")
    _emit(progress, "INFO", f"Source: {_display_source(source)}")
    _emit(progress, "INFO", f"Observation date: {observed_date}")
    _emit(
        progress,
        "INFO",
        "Enrichment mode: offline/local files" if offline else "Enrichment mode: online",
    )
    if nvd_api_key is None:
        nvd_api_key = os.environ.get("NVD_API_KEY")
    if not offline:
        _emit(
            progress,
            "INFO",
            "NVD exploit-reference enrichment: "
            + ("enabled" if nvd_api_key or nvd_file else "disabled (NVD_API_KEY not set)"),
        )

    raw, filename, source_url = _read_source(source, timeout)
    _emit(progress, "INFO", f"Loaded CSAF document: {filename} ({len(raw):,} bytes)")
    document = _load_json_bytes(raw, source, progress)
    source_hash = hashlib.sha256(raw).hexdigest()
    preliminary = _tracking_metadata(document, source_hash, filename, source_url)
    batch_id = f"{timestamp}_{_safe_component(preliminary['advisory_reference'])}"
    _emit(
        progress,
        "INFO",
        "Advisory: "
        f"{preliminary['advisory_reference']} revision "
        f"{preliminary['advisory_revision']} ({preliminary['vendor']})",
    )
    _emit(progress, "INFO", f"CSAF SHA-256: {source_hash}")
    _emit(progress, "INFO", f"Batch ID: {batch_id}")

    output_root = output_root.expanduser()
    output_root.mkdir(parents=True, exist_ok=True)
    target = output_root / batch_id
    if target.exists():
        _emit(progress, "ERROR", f"Execution directory already exists: {target}")
        raise Phase0Error(f"Execution directory already exists: {target}")
    temporary = output_root / f".{batch_id}.tmp-{uuid.uuid4().hex}"
    temporary.mkdir()

    try:
        findings = extract_findings(
            document, batch_id, source_hash, filename, source_url
        )
        if not findings:
            raise Phase0Error("CSAF document produced no CVE/product findings")
        finding_keys = {
            (str(row["cve"]), str(row["product_id"])) for row in findings
        }
        if len(finding_keys) != len(findings):
            raise Phase0Error("CSAF document produced duplicate CVE/product findings")
        cves = [str(row["cve"]) for row in findings]
        distinct_cves = sorted(set(cves))
        distinct_products = {str(row["product_id"]) for row in findings}
        status_counts = Counter(str(row["status"]) for row in findings)
        _emit(
            progress,
            "INFO",
            f"Extracted {len(findings):,} findings across "
            f"{len(distinct_cves):,} CVEs and {len(distinct_products):,} products",
        )
        _emit(
            progress,
            "INFO",
            "Finding statuses: "
            + ", ".join(
                f"{status}={count:,}" for status, count in sorted(status_counts.items())
            ),
        )
        _emit(progress, "INFO", f"Collecting enrichment for {len(distinct_cves):,} CVEs")
        enrichment, source_statuses = build_enrichment(
            distinct_cves,
            batch_id,
            observed_date,
            timeout,
            retries,
            offline,
            epss_file,
            kev_file,
            nvd_file,
            nvd_api_key,
            progress,
        )
        for source_name, details in source_statuses.items():
            source_message = f"{source_name}: {details['status']}"
            if details.get("message"):
                source_message += f" ({details['message']})"
            _emit(
                progress,
                "INFO" if details["status"] == "success" else "WARN",
                source_message,
            )
        _emit(progress, "INFO", f"Prepared {len(enrichment):,} enrichment rows")

        _emit(progress, "INFO", "Writing findings.csv")
        _emit(progress, "INFO", f"Preserving source CSAF as {filename}")
        (temporary / filename).write_bytes(raw)
        _write_csv(temporary / "findings.csv", FINDING_COLUMNS, findings)
        _emit(progress, "INFO", "Writing enrichment.csv")
        _write_csv(
            temporary / "enrichment.csv", ENRICHMENT_COLUMNS, enrichment
        )
        execution_started_at = started.isoformat().replace("+00:00", "Z")
        _emit(progress, "INFO", "Writing report-data.json")
        report_data = build_report_data(
            findings,
            enrichment,
            source_statuses,
            execution_started_at,
        )
        report_data_path = temporary / "report-data.json"
        report_data_path.write_text(
            json.dumps(report_data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        files = {
            "source_csaf": filename,
            "findings": "findings.csv",
            "enrichment": "enrichment.csv",
            "report_data": "report-data.json",
        }
        if html_report:
            report_filename = _report_filename(filename)
            _emit(
                progress,
                "INFO",
                f"Rendering {report_filename} from report-data.json",
            )
            persisted_report_data = json.loads(
                report_data_path.read_text(encoding="utf-8")
            )
            (temporary / report_filename).write_text(
                render_report_html(persisted_report_data), encoding="utf-8"
            )
            files["report_html"] = report_filename
        file_hashes = {
            name: hashlib.sha256((temporary / filename).read_bytes()).hexdigest()
            for name, filename in files.items()
        }
        manifest = {
            "format_version": BUNDLE_FORMAT_VERSION,
            "batch_id": batch_id,
            "execution_started_at": execution_started_at,
            "advisory_reference": preliminary["advisory_reference"],
            "advisory_revision": preliminary["advisory_revision"],
            "csaf_source_hash": source_hash,
            "source_filename": filename,
            "source_url": source_url,
            "observation_date": observed_date,
            "findings_count": len(findings),
            "enrichment_count": len(enrichment),
            "report_cve_count": len(report_data["cves"]),
            "report_affected_cve_count": report_data["kpis"]["affected_cves"],
            "report_product_count": len(report_data["products"]),
            "report_affected_product_count": report_data["kpis"][
                "affected_products"
            ],
            "report_product_version_count": sum(
                row["version_count"] for row in report_data["products"]
            ),
            "report_affected_product_version_count": report_data["kpis"][
                "affected_product_versions"
            ],
            "source_statuses": source_statuses,
            "files": files,
            "file_hashes": file_hashes,
        }
        _emit(progress, "INFO", "Writing manifest.json")
        (temporary / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        temporary.rename(target)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    elapsed = time.monotonic() - monotonic_start
    _emit(progress, "INFO", f"Execution bundle created: {target}")
    _emit(progress, "INFO", f"Completed successfully in {elapsed:.2f} seconds")
    return target


def _console_progress(level: str, message: str) -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{timestamp}] {level:<5} {message}", file=sys.stderr, flush=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate Phase 0 CSAF CSV exchange files"
    )
    parser.add_argument(
        "--url",
        required=True,
        type=_https_url,
        help="HTTPS URL of the published CSAF JSON document",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=runtime_paths().reports / "phase0",
        help="Parent directory for timestamped runs (default: ./output)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Do not query EPSS, KEV or NVD unless local files are supplied",
    )
    parser.add_argument(
        "--epss-file",
        type=Path,
        help="Local EPSS API JSON, CSV, or gzip-compressed CSV file",
    )
    parser.add_argument(
        "--nvd-file",
        type=Path,
        help="Local NVD CVE API 2.0 JSON file (also usable with --offline)",
    )
    parser.add_argument("--kev-file", type=Path, help="Local CISA KEV JSON feed")
    parser.add_argument("--timeout", type=float, default=15, help="HTTP timeout seconds")
    parser.add_argument(
        "--retries",
        type=int,
        default=1,
        help="Retries per enrichment download after the first attempt (default: 1)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress progress messages and print only the final directory or an error",
    )
    parser.add_argument(
        "--no-html-report",
        action="store_true",
        help="Generate report-data.json but skip the standalone HTML report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        output = generate_phase0(
            args.url,
            args.output_dir,
            offline=args.offline,
            timeout=args.timeout,
            retries=args.retries,
            epss_file=args.epss_file,
            kev_file=args.kev_file,
            nvd_file=args.nvd_file,
            html_report=not args.no_html_report,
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

# Compatibility hooks: production modules use their own explicit dependencies.
from . import network as _network, enrichment as _enrichment

def _http_bytes(*args, **kwargs):
    return _network._http_bytes(*args, **kwargs, _worker=_urlopen_worker)

def _nvd_exploit_values(*args, **kwargs):
    return _enrichment._nvd_exploit_values(*args, **kwargs, _request_json=_http_json)


if __name__ == "__main__":
    raise SystemExit(main())
