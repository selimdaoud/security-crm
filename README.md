# Security CRM

Security CRM is an Oracle APEX application for managing a security customer
base, portfolio, and security advisories. The repository also contains an
independent Python component that converts Oracle CSAF advisories into analysis
datasets and standalone HTML reports.

## Repository layout

| Path | Purpose |
| --- | --- |
| [`apex/`](apex/) | APEX application exports, shared static assets, and page components |
| [`database/sed-dashboard/`](database/sed-dashboard/) | Ordered SQL installation and validation scripts for the APEX application |
| [`csaf-analytics/`](csaf-analytics/) | Python CSAF processing, enrichment, report generation, and APEX import design |
| [`docs/`](docs/) | Product, architecture, operations, and historical handoff documentation |

## Where to start

- For the current product scope, read [`docs/product/mvp.md`](docs/product/mvp.md).
- For the APEX application artifacts, read [`apex/README.md`](apex/README.md).
- For database setup, read [`database/README.md`](database/README.md).
- For CSAF report generation and import, read
  [`csaf-analytics/README.md`](csaf-analytics/README.md).
- For all other documents, use [`docs/README.md`](docs/README.md).

## Phase 1: latest Oracle advisories within N days

Phase 1 discovers the latest CPU, CSPU and Security Alert initially published
within the last N days, then runs the existing Phase 0 extraction and enrichment
for each selected advisory. From the repository root:

```sh
csaf-analytics/.venv/bin/python csaf-analytics/csaf_phase1.py --days 30
# Include the corresponding cohort report for every new advisory bundle:
csaf-analytics/.venv/bin/python csaf-analytics/csaf_phase1.py --days 30 --cohorts
# Equivalent unified command:
csaf-analytics/.venv/bin/csaf-analytics phase1 --days 30 --cohorts
# Limit advisory types or override the output directory:
csaf-analytics/.venv/bin/csaf-analytics phase1 --days 90 \
  --types cpu cspu --output-dir phase1-reports/quarter
```

Defaults are **30 days**, all three advisory types, and
`phase1-reports/<UTC-timestamp>_<run-id>/` relative to the current working
directory. Each run contains `summary.json`, the discovery index snapshot and
separate Phase 0 bundles for the selected types. These bundles can be passed to
`cohort_report.py`. With `--cohorts`, Phase 1 invokes the existing cohort generator
for each new bundle and writes its four output files into a sibling
`<phase0-batch>_cohorts/` directory. This uses the optional `cohorts` dependency
installed by the quick-start command. Use `--cohort-rules custom.yaml` with
`--cohorts` to override the default catalogue. Phase 1 does not merge advisories.

Selection uses the CSAF initial publication date in an inclusive rolling UTC
window. A recent revision of an older advisory does not make it newly eligible.
Only final publications with an already-released current revision are selected.
A type with no publication in the window is recorded explicitly and is not an
error. Discovery or processing failures return exit code 1 while allowing other
types to complete; a candidate discovery failure does not silently select an
older advisory. The summary retains selected revisions, source hashes, bundle
paths, enrichment statuses and errors. Requested cohort reports have their own
status, HTML path and counts in the summary. A cohort failure preserves the
advisory bundle, allows other types to continue and returns exit code 1. Without
`--cohorts`, cohort generation remains disabled.

Phase 0 enrichment options are supported, including local EPSS/KEV/NVD files,
`--timeout`, `--retries` and `--no-html-report` (advisory HTML only; explicitly
requested cohort HTML is still generated). `--offline` disables online
enrichment only: discovery and CSAF downloads still require network access.
See the [Phase 1 guide](csaf-analytics/README.md#phase-1-latest-of-each-type-within-n-days)
for full behaviour and output details.

## Repository conventions

- Documentation and file names are in English.
- `apex/static/dashboard.css` is the editable source for the shared dashboard
  stylesheet. Copies inside an APEX export are snapshots of the exported app.
- `apex/exports/sed-dashboard-2/` is the current full split APEX export.
- `apex/exports/legacy/` contains older exports kept only for comparison.
- Generated CSAF inputs and outputs live under `csaf-analytics/var/` and are not
  source code.
