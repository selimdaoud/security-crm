# CSAF Analytics

CSAF Analytics converts an OASIS CSAF 2.0 advisory into row-level findings,
time-stamped threat enrichment, a versioned report model, and a standalone HTML
report. The generator has no Oracle or APEX dependency and uses only the Python
standard library for the core advisory pipeline. Cohort generation requires the
optional PyYAML dependency (`[cohorts]`).

Online enrichment supports:

- FIRST EPSS scores
- CISA Known Exploited Vulnerabilities
- NVD references tagged `Exploit`

## Advisory discovery source

Oracle's security publication RSS feed is the source used to discover new or
updated CPU, CSPU and out-of-cycle Security Alert publications:

```text
https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml
```

The APEX automation **Monitor Oracle Security Publications** reads this feed
daily at 06:00 and reconciles its entries into `SECURITY_PUBLICATIONS`. On the
first execution, existing feed entries establish the baseline as `CURRENT`.
Subsequent unseen entries are marked `NEW`; previously known entries whose
title, advisory URL or source publication date changed are marked `UPDATED`.

Phase 0 still accepts an explicit published CSAF JSON URL through `--url`.
Phase 1 now connects discovery to processing: it reads Oracle's public advisory
index, follows the published CSAF links, and runs the existing Phase 0 generator
for the latest CPU, CSPU and Security Alert initially published within a lookback
window. This is independent of the existing APEX RSS monitor; it does not update
`SECURITY_PUBLICATIONS`.

## Phase 1: latest of each type within N days

Run from the project directory:

```sh
python3 csaf_phase1.py --days 30
# Also generate a cohort report for each new advisory bundle:
python3 csaf_phase1.py --days 30 --cohorts
# Equivalent installed/package command:
csaf-analytics phase1 --days 30 --cohorts
# Choose specific types or an output location:
python3 csaf_phase1.py --days 90 --types cpu cspu --output-dir phase1-reports/quarter
```

The default is **30 days**, all three types (`cpu`, `cspu`, `security-alert`), and
`phase1-reports/` relative to the current working directory. Phase 1 deliberately
uses this default independently of the Phase 0 runtime tree; use `--output-dir`
to override it. Each invocation creates
an independent timestamped run:

```text
phase1-reports/<UTC-timestamp>_<run-id>/
├── summary.json
├── discovery-index.html
├── cpu/<phase0-batch>/...             # when an eligible CPU exists
├── cpu/<phase0-batch>_cohorts/...     # with --cohorts; outside the immutable bundle
├── cspu/<phase0-batch>/...
└── security-alert/<phase0-batch>/...
```

Selection uses the inclusive rolling UTC window `[run start - N days, run start]`
and CSAF `document.tracking.initial_release_date`, not the latest revision date.
Only `final` publications whose current revision is also already released are
eligible. The latest eligible initial publication wins separately for each type;
a recent revision of an older advisory does not make that advisory newly eligible.
The downloaded current revision is retained. Published advisory links and their
CSAF references are followed rather than guessing URLs from a release calendar.
CPU/CSPU filename months and the index's last-revision dates are used to avoid
fetching clearly older publications. Other candidates are checked against their
CSAF metadata. This covers the public advisory index, not pre-2021 archives.

`summary.json` records the date window, selected IDs/revisions, source URLs and
hashes, candidate eligibility, relative bundle paths, enrichment source statuses,
and errors. The downloaded index is retained with its hash. The CSAF source hash
is checked again against the Phase 0 bundle to detect an advisory changing during
the run. HTML index revision numbers and CSAF revision numbers are independent;
the recorded advisory revision comes from CSAF.

A type with no eligible publication is recorded as `no_publication_in_window`;
that is a successful outcome. Discovery or processing errors return exit code 1;
other types continue and completed bundles remain available. If a candidate
cannot be inspected, that type is marked `discovery_failed` rather than silently
falling back to an older advisory. An entirely unrecognised index is a discovery
failure. A run with no eligible publications returns 0 and status `no_publications`.
Repeated executions intentionally create fresh snapshots, including enrichment;
there is no incremental state or skip-previously-processed behaviour.

Phase 0 enrichment options are supported: `--epss-file`, `--kev-file`,
`--nvd-file`, `--offline`, `--timeout`, `--retries`, `--quiet`, and
`--no-html-report`. `NVD_API_KEY` is inherited through Phase 0. **`--offline`
disables online enrichment only**; advisory discovery and CSAF downloads still
require network access. As in Phase 0, a completed bundle can contain unavailable
or disabled enrichment sources; their individual statuses are saved in the bundle
and Phase 1 summary.

Each output bundle is schema-8 Phase 0 output and can be supplied directly to
`cohort_report.py`. Add `--cohorts` to invoke that same generator automatically
after each newly generated bundle has passed its source-hash check. Install the
optional dependency first with `python -m pip install '.[cohorts]'` from this
project directory. Use `--cohort-rules path/to/catalogue.yaml` with `--cohorts`
to select a custom catalogue; otherwise the bundled Oracle rules apply.

Cohort output sits beside each advisory bundle in `<phase0-batch>_cohorts/`,
containing `cohort-view.html`, `cohort-data.json`, `cohort-memberships.csv` and
`cohort-rules.yaml`. The source bundle remains immutable. Each type's
`cohort_report` summary entry records its status, relative directory, HTML path
and cohort counts. Types without a new bundle have status `not_generated`.
Without `--cohorts`, the cohort generator and its optional dependency are not
loaded. `--no-html-report` skips only the advisory HTML; explicitly requested
cohort HTML is still generated.

A cohort failure marks that type `cohort_failed`, retains its completed advisory
bundle and lets other types continue. The run returns exit code 1 and status
`partial_failure` when an advisory bundle succeeded but requested cohorts failed.
The cohort error is retained in `summary.json`. Phase 1 does not merge advisories.
The original `csaf_phase0.py --url ...` workflow remains available.

## Quick start

From the repository root, use the [root quick start](../README.md#first-successful-run)
and [contributor commands](../CONTRIBUTING.md). The following commands assume
this component directory is the working directory:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[cohorts]'
.venv/bin/csaf-analytics --help
.venv/bin/python ../scripts/demo_reports.py
```

The demo uses only the committed synthetic inputs, requires no API keys or live
feeds, and verifies its expected priorities and counts. Its default output parent
is `var/reports/demo/` in this component. Use `--output-dir DIR` to override it.

Published commands are `report`, `phase1`, `cohorts`, `kev` and `ledger`.
`COMMAND --help` documents each command. Legacy `csaf_phase0.py --url ...` and
`csaf-analytics --url ...` invocations remain supported. Report generation from a
real URL requires network access even with `--offline`, which disables online
enrichment only. See the [baseline scope](../docs/development/baseline-scope.md)
for local-only features and historical experiments excluded from this checkout.

## Standalone Oracle KEV report

The Oracle KEV report is separate from the advisory-specific Phase 0 report. It
joins Oracle's public CVE-to-advisory mapping with the current CISA Known
Exploited Vulnerabilities catalog and includes entries added during the last
365 days by default:

```bash
python3 oracle_kev_report.py --output-dir var/output
```

Use `-d DIR` (or `--publish-dir DIR`) to additionally publish the generated
HTML and its SHA-256 checksum under stable filenames. The directory is created
when necessary and existing files with the same names are replaced:

```bash
python3 oracle_kev_report.py \
  --output-dir var/output \
  -d /path/to/kev-reports
```

This writes the following files without changing the timestamped bundle:

```text
/path/to/kev-reports/report-oracle-kev.html
/path/to/kev-reports/report-oracle-kev.html.cksum
```

The checksum file uses the conventional format:

```text
<sha256-hex>  report-oracle-kev.html
```

An installed source tree also provides:

```bash
oracle-kev-report --output-dir var/output
```

Use `--days` to change the rolling window or `--as-of YYYY-MM-DD` to reproduce
a report for a historical cutoff. `--oracle-map-file`, `--kev-file`, and
`--nvd-file` accept local source snapshots for offline or reproducible
execution. NVD publication timestamps are used to calculate the elapsed days
between CVE publication and CISA KEV addition. This is a cataloguing-lag metric,
not a measurement of time to first exploitation.

Each run creates a separate bundle:

```text
var/output/oracle-kev/<UTC timestamp>_ORACLE_KEV/
├── manifest.json
├── oracle-kev-report-data.json
└── report-oracle-kev.html
```

The report treats KEV membership as evidence that exploitation has occurred in
the wild, not as proof that exploitation is continuing at report time. Product
and version applicability must be confirmed in the linked Oracle advisory.
The decision list provides two explicit rolling-window views: KEVs added in the
last 90 days and KEVs added in the last year. The 90-day view is selected by
default; selecting the one-year view displays the complete default 365-day
report window. Both views retain the newest-to-oldest KEV addition order and
can be combined with the product, text, and ransomware filters.

For lightweight automation, the standalone HTML contains a server-rendered
90-day count that does not require JavaScript execution:

```html
<meta name="new90D" content="6">
```

The `content` value is regenerated from the report's `added_last_90_days` KPI
on every run and is intended as a stable integration contract for APEX or
PL/SQL consumers.

The current APEX iframe and dashboard-button integration, together with the
proposed automated CLOB delivery design, is documented in
[`../docs/operations/oracle-kev-dashboard.md`](../docs/operations/oracle-kev-dashboard.md).

Set `NVD_API_KEY` in the environment to enable NVD exploit-reference
enrichment. The key is sent only in the HTTP header and is never logged.

```bash
export NVD_API_KEY='your-key'
```

## Generated bundle

Every successful execution creates a new UTC timestamped directory and never
overwrites an existing run:

```text
var/output/
└── 20260806T183246Z_CPUJul2026csaf/
    ├── cpujul2026csaf.json
    ├── findings.csv
    ├── enrichment.csv
    ├── report-data.json
    ├── report-cpujul2026.html
    └── manifest.json
```

The directory name is the `batch_id` carried by the manifest and both CSV
files. The report name is derived from the published CSAF basename:
`cpujul2026csaf.json` becomes `report-cpujul2026.html`. It is generated by
reading the persisted `report-data.json` and embedding the same model for
standalone viewing.

The exact original CSAF source is retained under its published URL basename,
such as `cpujul2026csaf.json`, alongside the five generated artifacts. For the
target APEX workflow, all six files will be packaged into one ZIP; automatic ZIP
creation is not implemented yet.
The exact generated HTML report is retained for historical display, while JSON and CSV
data support metrics and relational analysis. See the [APEX import
design](docs/apex-import.md).

## Project layout

```text
src/csaf_analytics/       Python package
database/phase0/          Current pilot Oracle objects
docs/                     Architecture and operating documentation
examples/                 Reference output
tests/                    Offline automated tests
var/input/                Local CSAF source documents, ignored by Git
var/output/               Local generated bundles, ignored by Git
```

The current implementation remains in `src/csaf_analytics/phase0.py`. It will
be split into focused parser, enrichment, bundle, and reporting modules in a
later refactoring step.

## Documentation

- [Architecture](docs/architecture.md)
- [APEX import design](docs/apex-import.md)
- [Data model and import contract](docs/data-model-import-contract.md)
- [APEX advisory load page implementation plan](docs/apex-advisory-load-page-plan.md)
- [Report data contract](docs/report-data-schema.md)
- [Operations guide](docs/operations.md)
- [Development guide](docs/development.md)
- [Phase 0 database objects](database/README.md)

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The test suite is offline and does not require Oracle Database.

## Current implementation boundary

The database scripts under `database/phase0/` define the original manual CSV
staging pilot as repository reference material; they are not deployed in the
current APEX application. The target single-ZIP APEX upload, historical HTML
storage, and report metric tables are documented but not yet implemented.
