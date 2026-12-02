"""Resumable OpenCVE vendor/product enrichment for an existing Oracle ledger."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request


BASE = "https://app.opencve.io/api/v2/cves/"


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS opencve_cve (
            cve TEXT PRIMARY KEY, source_url TEXT NOT NULL,
            fetched_at TEXT NOT NULL, source_updated_at TEXT,
            status TEXT NOT NULL CHECK(status IN ('success','not_found','error')),
            http_status INTEGER, last_error TEXT, response_json TEXT
        );
        CREATE TABLE IF NOT EXISTS opencve_component (
            cve TEXT NOT NULL REFERENCES opencve_cve(cve),
            vendor TEXT NOT NULL, product TEXT NOT NULL,
            raw_identity TEXT NOT NULL,
            relationship_basis TEXT NOT NULL DEFAULT 'OpenCVE CVE vendor/product association; Oracle inclusion unverified',
            PRIMARY KEY(cve,vendor,product)
        );
        CREATE INDEX IF NOT EXISTS opencve_component_vendor_ix ON opencve_component(vendor,product);
        CREATE VIEW IF NOT EXISTS oracle_cve_component_candidates AS
        SELECT DISTINCT m.cve, m.product AS oracle_product, m.supported_versions,
            m.advisory_url, c.vendor AS component_vendor, c.product AS component_product,
            c.relationship_basis, o.source_url, o.fetched_at, o.status AS enrichment_status
        FROM cve_mapping m JOIN opencve_component c ON c.cve=m.cve
        JOIN opencve_cve o ON o.cve=c.cve;
    """)


def identities(document, cve):
    if not isinstance(document, dict) or document.get("cve_id") != cve:
        raise ValueError("Response CVE does not match requested identifier")
    vendors = document.get("vendors")
    if not isinstance(vendors, list) or any(not isinstance(v, str) for v in vendors):
        raise ValueError("Response has no valid vendors list")
    pairs = set()
    for value in vendors:
        if "$PRODUCT$" in value:
            vendor, product = value.split("$PRODUCT$", 1)
            if not vendor or not product:
                raise ValueError("Malformed OpenCVE product identity")
            pairs.add((vendor, product, value))
    return sorted(pairs)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward the token to a redirected host.
        return None


def fetch(cve, token):
    request = urllib.request.Request(BASE + cve, headers={
        "Authorization": "Bearer " + token, "Accept": "application/json",
        "User-Agent": "security-crm-opencve-enrichment/1.0",
    })
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
            raw = response.read(10_000_001)
            if len(raw) > 10_000_000:
                raise ValueError("Response exceeds 10 MB")
            document = json.loads(raw)
            identities(document, cve)
            return cve, 200, document, None
    except urllib.error.HTTPError as exc:
        message = "HTTP " + str(exc.code)
        if exc.headers.get("Retry-After"):
            message += "; Retry-After=" + exc.headers["Retry-After"]
        try:
            detail = json.loads(exc.read(4000)).get("error")
            if detail:
                message += "; " + json.dumps(detail)
        except (ValueError, AttributeError):
            pass
        return cve, exc.code, None, message.replace(token, "[REDACTED]")
    except Exception as exc:
        return cve, None, None, (type(exc).__name__ + ": " + str(exc)).replace(token, "[REDACTED]")


def store(db, result):
    cve, code, document, error = result
    pairs = identities(document, cve) if document is not None else []
    status = "success" if document is not None else "not_found" if code == 404 else "error"
    now = datetime.now(timezone.utc).isoformat()
    with db:
        # Failed refreshes retain the last successful payload and its associations.
        db.execute("""INSERT INTO opencve_cve VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(cve) DO UPDATE SET
                fetched_at=excluded.fetched_at, status=excluded.status,
                http_status=excluded.http_status, last_error=excluded.last_error,
                source_updated_at=COALESCE(excluded.source_updated_at,opencve_cve.source_updated_at),
                response_json=COALESCE(excluded.response_json,opencve_cve.response_json)
            """, (cve, BASE+cve, now, document.get("updated_at") if document else None,
                  status, code, error, json.dumps(document) if document is not None else None))
        if document is not None:
            db.execute("DELETE FROM opencve_component WHERE cve=?", (cve,))
            db.executemany("INSERT INTO opencve_component(cve,vendor,product,raw_identity) VALUES(?,?,?,?)",
                           [(cve, *pair) for pair in pairs])
    return status


def enrich(database, token, *, workers=4, interval=0.25, refresh=False, limit=None):
    # mode=rw refuses to silently create a new, empty ledger at a mistyped path.
    with sqlite3.connect(database.resolve().as_uri()+"?mode=rw", uri=True) as db:
        db.execute("PRAGMA foreign_keys=ON")
        initialize(db)
        query = "SELECT DISTINCT cve FROM cve_mapping"
        if not refresh:
            query += " WHERE cve NOT IN (SELECT cve FROM opencve_cve WHERE status IN ('success','not_found'))"
        cves = [r[0] for r in db.execute(query+" ORDER BY cve DESC")]
        if limit is not None:
            cves = cves[:limit]
        if any(not re.fullmatch(r"CVE-\d{4}-\d{4,}", c) for c in cves):
            raise ValueError("Ledger contains an invalid CVE identifier")
        print(json.dumps({"pending": len(cves)}), flush=True)
        counts = {}
        stop = False
        consecutive_errors = 0
        # Small bounded batches avoid scheduling thousands of requests after a quota error.
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for start in range(0, len(cves), workers):
                futures = []
                for cve in cves[start:start+workers]:
                    futures.append(pool.submit(fetch, cve, token))
                    time.sleep(interval)
                for future in futures:
                    result = future.result()
                    status = store(db, result)
                    counts[status] = counts.get(status, 0)+1
                    consecutive_errors = consecutive_errors+1 if status == "error" else 0
                    if result[1] in (401,403,429) or consecutive_errors >= 8:
                        stop = True
                    if status == "error":
                        print(json.dumps({"cve":result[0], "error":result[3]}), flush=True)
                completed = sum(counts.values())
                if completed % 100 < workers or stop or completed == len(cves):
                    print(json.dumps({"completed":completed,"total":len(cves),"counts":counts}), flush=True)
                if stop:
                    print("Stopped after authentication, quota, or repeated service errors; rerun to resume.", flush=True)
                    break
        return 1 if stop or counts.get("error") else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--interval", type=float, default=0.25, help="Seconds between requests (default 0.25).")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args(argv)
    if not 1 <= args.workers <= 8 or args.interval < 0.1 or (args.limit is not None and args.limit < 1):
        parser.error("Use 1–8 workers, interval >=0.1 and a positive limit.")
    token = os.environ.get("OPENCVE_TOKEN", "")
    if not re.fullmatch(r"opc_org\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
        parser.error("Set OPENCVE_TOKEN to your organization API token.")
    try:
        return enrich(args.database, token, workers=args.workers, interval=args.interval,
                      refresh=args.refresh, limit=args.limit)
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(str(exc).replace(token,"[REDACTED]"), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted. Committed results are retained; rerun to resume.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
