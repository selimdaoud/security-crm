"""Discover the latest published Oracle advisory of each type and run Phase 0."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
from html.parser import HTMLParser
import json
import math
from pathlib import Path
import re
import sys
from urllib.parse import urljoin, urlsplit, urlunsplit
import uuid

from .phase0 import (Phase0Error, _emit, _load_json_bytes, _http_bytes,
                     _console_progress, generate_phase0)

INDEX_URL = "https://www.oracle.com/security-alerts/"
TYPES = ("cpu", "cspu", "security-alert")
MONTHS = {name: i for i, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


class Phase1Error(Phase0Error):
    """Discovery or validation could not establish a reliable selection."""


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.row_dates = {}
        self._row_links = None
        self._row_text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "tr":
            self._row_links, self._row_text = [], []
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href)
                if self._row_links is not None:
                    self._row_links.append(href)

    def handle_data(self, data):
        if self._row_links is not None:
            self._row_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() != "tr" or self._row_links is None:
            return
        text = " ".join(self._row_text)
        match = re.search(r"\b(\d{1,2})\s+([A-Za-z]+)\s+(\d{4})\b", text)
        if match and match[2][:3].lower() in MONTHS:
            try:
                date = datetime(int(match[3]), MONTHS[match[2][:3].lower()], int(match[1]),
                                23, 59, 59, 999999, tzinfo=timezone.utc)
                for href in self._row_links:
                    self.row_dates[href] = date
            except ValueError:
                pass
        self._row_links = None


def _oracle_url(href: str, base: str) -> str | None:
    parsed = urlsplit(urljoin(base, href.strip()))
    if (parsed.scheme != "https" or parsed.hostname not in {"oracle.com", "www.oracle.com"}
            or parsed.username is not None or parsed.password is not None or parsed.port not in (None, 443)):
        return None
    return urlunsplit(("https", "www.oracle.com", parsed.path, "", ""))


def _publication(url: str) -> tuple[str, tuple[int, int] | None] | None:
    name = urlsplit(url).path
    match = re.fullmatch(r"/security-alerts/(cpu|cspu)([a-z]{3})(\d{4})\.html", name, re.I)
    if match and match[2].lower() in MONTHS:
        return match[1].lower(), (int(match[3]), MONTHS[match[2].lower()])
    if re.fullmatch(r"/security-alerts/alert-cve-\d{4}-\d+\.html", name, re.I):
        return "security-alert", None
    return None


def discover_candidates(raw: bytes, cutoff: datetime) -> dict[str, list[str]]:
    """Use actual links, never predict a publication from the release calendar."""
    parser = _Links()
    parser.feed(raw.decode("utf-8-sig"))
    result = {kind: set() for kind in TYPES}
    for href in parser.links:
        url = _oracle_url(href, INDEX_URL)
        publication = _publication(url) if url else None
        if publication:
            # A publisher-reported last revision before the window also bounds
            # the initial release. This avoids fetching pre-CSAF historical alerts.
            if href in parser.row_dates and parser.row_dates[href] < cutoff:
                continue
            kind, month = publication
            # Month is only a download optimisation; CSAF timestamps decide eligibility.
            if month is None or month >= (cutoff.year, cutoff.month):
                result[kind].add(url)
    return {kind: sorted(urls) for kind, urls in result.items()}


def resolve_csaf(raw: bytes, advisory_url: str) -> str:
    parser = _Links()
    parser.feed(raw.decode("utf-8-sig"))
    urls = set()
    for href in parser.links:
        url = _oracle_url(href, advisory_url)
        if url and re.search(r"/[^/]*csaf\.json$", urlsplit(url).path, re.I):
            urls.add(url)
    if len(urls) != 1:
        raise Phase1Error(f"Expected one CSAF link in {advisory_url}; found {len(urls)}")
    return urls.pop()


def _date(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError("timezone missing")
        return result.astimezone(timezone.utc)
    except (ValueError, AttributeError, TypeError) as exc:
        raise Phase1Error(f"Invalid CSAF release timestamp: {value!r}") from exc


def inspect_csaf(raw: bytes, csaf_url: str, advisory_url: str) -> dict:
    document = _load_json_bytes(raw, csaf_url)
    try:
        metadata = document["document"]
        tracking = metadata["tracking"]
        identifier = tracking["id"]
        if document.get("document", {}).get("csaf_version") != "2.0":
            raise Phase1Error("Expected CSAF version 2.0")
        if metadata["publisher"]["name"].casefold() != "oracle":
            raise Phase1Error("CSAF publisher is not Oracle")
        if not isinstance(identifier, str) or not identifier.strip():
            raise Phase1Error("CSAF tracking ID is empty")
        # The fetched CSAF must explicitly refer back to the selected advisory.
        references = metadata.get("references", [])
        if not any(_oracle_url(ref.get("url", ""), csaf_url) == advisory_url for ref in references):
            raise Phase1Error("CSAF does not reference the selected advisory")
        initial = _date(tracking["initial_release_date"])
        current = _date(tracking["current_release_date"])
        if current < initial:
            raise Phase1Error("CSAF revision date precedes initial publication")
        return {"advisory_url": advisory_url, "csaf_url": csaf_url,
                "title": metadata.get("title", identifier), "advisory_id": identifier,
                "revision": str(tracking["version"]), "publication_status": tracking["status"],
                "initial_release_date": initial.isoformat(), "current_release_date": current.isoformat(),
                "source_sha256": hashlib.sha256(raw).hexdigest()}
    except (KeyError, TypeError, AttributeError) as exc:
        raise Phase1Error(f"Missing or invalid CSAF metadata in {csaf_url}: {exc}") from exc


def _write_summary(run: Path, summary: dict) -> None:
    temporary = run / "summary.json.tmp"
    temporary.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(run / "summary.json")


def generate_cohort_report(bundle: Path, destination: Path, rules_path: Path | None = None) -> dict:
    """Load the optional generator only when cohort reporting was requested."""
    try:
        from .cohorts import generate
    except ImportError as exc:
        raise Phase1Error(
            f"Cohort generator unavailable ({exc}). Install the project with its cohorts extra: "
            "python -m pip install '.[cohorts]'"
        ) from exc
    return generate(bundle, destination, rules_path)


def generate_phase1(output_root: Path = Path("phase1-reports"), *, days: int = 30,
                    types=TYPES, timeout: float = 15, retries: int = 1,
                    offline: bool = False, epss_file: Path | None = None,
                    kev_file: Path | None = None, nvd_file: Path | None = None,
                    html_report: bool = True, cohort_reports: bool = False,
                    cohort_rules: Path | None = None, now: datetime | None = None,
                    progress=None) -> Path:
    """One independent Phase 0 bundle per type, with durable per-type outcomes."""
    if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
        raise Phase1Error("days must be a positive integer")
    if cohort_rules is not None and not cohort_reports:
        raise Phase1Error("cohort_rules requires cohort reporting (--cohorts)")
    kinds = tuple(dict.fromkeys(types))
    if not kinds or any(kind not in TYPES for kind in kinds):
        raise Phase1Error(f"types must contain one or more of {TYPES}")
    if not math.isfinite(timeout) or timeout <= 0 or retries < 0:
        raise Phase1Error("timeout must be finite and positive; retries cannot be negative")
    started = now or datetime.now(timezone.utc)
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    started = started.astimezone(timezone.utc)
    try:
        cutoff = started - timedelta(days=days)
    except OverflowError as exc:
        raise Phase1Error("days exceeds the supported date range") from exc
    root = Path(output_root).expanduser().resolve()
    run = root / (started.strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:8])
    run.mkdir(parents=True)
    summary = {"schema_version": 1, "phase": 1, "started_at": started.isoformat(),
               "days": days, "window_start": cutoff.isoformat(), "window_end": started.isoformat(),
               "date_basis": "CSAF document.tracking.initial_release_date (inclusive UTC window)",
               "discovery_url": INDEX_URL, "cohort_reports": cohort_reports,
               "cohort_rules": str(cohort_rules) if cohort_rules is not None else None,
               "status": "running", "results": {}}
    for kind in kinds:
        summary["results"][kind] = {"status": "pending", "candidates": [], "errors": []}
        if cohort_reports:
            summary["results"][kind]["cohort_report"] = {"status": "not_generated"}
    _write_summary(run, summary)

    def download(url, label):
        return _http_bytes(url, timeout, retries, progress, label)

    try:
        _emit(progress, "INFO", f"Phase 1 publication window: {cutoff.isoformat()} to {started.isoformat()}")
        raw_index = download(INDEX_URL, "Oracle advisory index")
        (run / "discovery-index.html").write_bytes(raw_index)
        summary["discovery_sha256"] = hashlib.sha256(raw_index).hexdigest()
        candidates = discover_candidates(raw_index, cutoff)
        if not any(discover_candidates(raw_index, datetime.min.replace(tzinfo=timezone.utc)).values()):
            # Distinguish a changed/broken discovery page from an empty time window.
            raise Phase1Error("Oracle index contains no recognised advisories; discovery cannot be verified")
        # A valid index with old CPU/CSPUs only is still a legitimate empty window.
        for kind in kinds:
            outcome = summary["results"][kind]
            eligible = []
            for advisory_url in candidates[kind]:
                try:
                    page = download(advisory_url, f"{kind} advisory")
                    csaf_url = resolve_csaf(page, advisory_url)
                    raw = download(csaf_url, f"{kind} CSAF")
                    metadata = inspect_csaf(raw, csaf_url, advisory_url)
                    initial = _date(metadata["initial_release_date"])
                    current = _date(metadata["current_release_date"])
                    metadata["eligible"] = (metadata["publication_status"] == "final"
                                            and cutoff <= initial <= started and current <= started)
                    outcome["candidates"].append(metadata)
                    if metadata["eligible"]:
                        eligible.append(metadata)
                except (Phase0Error, OSError, ValueError, UnicodeError) as exc:
                    outcome["errors"].append({"advisory_url": advisory_url, "error": str(exc)})
                    _emit(progress, "WARN", f"{advisory_url}: {exc}")
            if outcome["errors"]:
                # Never silently select an older report when a newer candidate could not be inspected.
                outcome["status"] = "discovery_failed"
            elif not eligible:
                outcome["status"] = "no_publication_in_window"
            else:
                selected = max(eligible, key=lambda item: (item["initial_release_date"],
                                                          item["current_release_date"], item["advisory_id"]))
                outcome["selected"] = selected
                outcome["status"] = "selected"
            _write_summary(run, summary)
        for kind, outcome in summary["results"].items():
            if outcome["status"] != "selected":
                continue
            selected = outcome["selected"]
            try:
                _emit(progress, "INFO", f"Processing latest {kind}: {selected['advisory_id']}")
                bundle = generate_phase0(selected["csaf_url"], run / kind, offline=offline,
                                         timeout=timeout, retries=retries, epss_file=epss_file,
                                         kev_file=kev_file, nvd_file=nvd_file, html_report=html_report,
                                         now=started, progress=progress)
                outcome["bundle"] = str(bundle.relative_to(run))
                manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
                if manifest["csaf_source_hash"] != selected["source_sha256"]:
                    raise Phase1Error("CSAF changed after discovery; rerun Phase 1 to select its new revision")
                outcome["status"] = "completed"
                outcome["source_statuses"] = manifest.get("source_statuses", {})
            except (Phase0Error, OSError, ValueError, KeyError) as exc:
                outcome["status"] = "processing_failed"
                outcome["errors"].append({"error": str(exc)})
                _emit(progress, "ERROR", f"{kind}: {exc}")
            _write_summary(run, summary)
            if cohort_reports and outcome["status"] == "completed":
                destination = bundle.parent / f"{bundle.name}_cohorts"
                outcome["cohort_report"] = {"status": "generating",
                                            "directory": str(destination.relative_to(run))}
                _write_summary(run, summary)
                try:
                    _emit(progress, "INFO", f"Generating cohorts for {selected['advisory_id']}")
                    cohort_data = generate_cohort_report(bundle, destination, cohort_rules)
                    outcome["cohort_report"].update(
                        status="completed", html=str((destination / "cohort-view.html").relative_to(run)),
                        summary=cohort_data["summary"])
                except (Phase0Error, OSError, ValueError, KeyError) as exc:
                    outcome["status"] = "cohort_failed"
                    outcome["cohort_report"].update(status="failed", error=str(exc))
                    outcome["errors"].append({"stage": "cohorts", "error": str(exc)})
                    _emit(progress, "ERROR", f"{kind} cohorts: {exc}")
                _write_summary(run, summary)
        failed = any(item["status"].endswith("failed") for item in summary["results"].values())
        completed = any(item["status"] in {"completed", "cohort_failed"} for item in summary["results"].values())
        summary["status"] = "partial_failure" if failed and completed else "failed" if failed else "completed" if completed else "no_publications"
    except (Phase0Error, OSError, ValueError, UnicodeError) as exc:
        summary["status"] = "failed"
        summary["error"] = str(exc)
        for outcome in summary["results"].values():
            if outcome["status"] == "pending":
                outcome["status"] = "discovery_failed"
        _emit(progress, "ERROR", str(exc))
    finally:
        summary["finished_at"] = datetime.now(timezone.utc).isoformat()
        _write_summary(run, summary)
    return run


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=30, help="Publication lookback in days (default: 30)")
    parser.add_argument("--types", nargs="+", choices=TYPES, default=list(TYPES), help="Default: all three types")
    parser.add_argument("--output-dir", type=Path, default=Path("phase1-reports"),
                        help="Run parent directory (default: phase1-reports relative to working directory)")
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--offline", action="store_true", help="Disable online enrichment; discovery and CSAF downloads still require network")
    for name in ("epss", "kev", "nvd"):
        parser.add_argument(f"--{name}-file", type=Path, help=f"Local {name.upper()} enrichment snapshot")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--no-html-report", action="store_true", help="Skip advisory HTML; requested cohort HTML is still generated")
    parser.add_argument("--cohorts", action="store_true", help="Generate a cohort report for each new advisory bundle (requires cohorts extra)")
    parser.add_argument("--cohort-rules", type=Path, help="Custom cohort YAML catalogue (requires --cohorts)")
    args = parser.parse_args(argv)
    try:
        run = generate_phase1(args.output_dir, days=args.days, types=args.types, timeout=args.timeout,
                              retries=args.retries, offline=args.offline, epss_file=args.epss_file,
                              kev_file=args.kev_file, nvd_file=args.nvd_file,
                              html_report=not args.no_html_report, cohort_reports=args.cohorts,
                              cohort_rules=args.cohort_rules,
                              progress=None if args.quiet else _console_progress)
        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    except (Phase0Error, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(run)
    return 1 if summary["status"] in {"failed", "partial_failure"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
