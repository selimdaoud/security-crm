# Security CRM

Security CRM contains an Oracle APEX security-advisory application and independent
Python tools for CSAF extraction, enrichment, prioritization and cohort reports.
The Python reports run without Oracle Database or APEX.

## First successful run

Requirements: Python 3.10+ and a browser. Install Node.js to run all JavaScript
checks; it is not needed to open generated reports. Run these commands from the
repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e './csaf-analytics[cohorts]'
.venv/bin/python scripts/demo_reports.py
```

Installation may download Python packages. The demo itself is entirely offline:
it uses synthetic CSAF, EPSS, KEV and NVD inputs, checks the expected results, and
prints the location of `demo-summary.json` with the two HTML report paths. Its
expected outcome is **2 affected CVEs, 2 affected findings, 2 cohorts, one P1 and
one P2**. A third finding is explicitly not affected and is excluded from cohorts.
The demo uses a fixed synthetic observation time and writes a new run directory
each time. No credentials or real vulnerability data are required.

```sh
# Offline regression suite; Node.js enables the browser-code checks.
.venv/bin/python -m unittest discover -s csaf-analytics/tests -v
```

For wheel building and a clean installed-package check, follow
[CONTRIBUTING.md](CONTRIBUTING.md). The [synthetic fixture guide](csaf-analytics/examples/offline/README.md)
describes every input and expected output.

## Published command-line tools

```sh
.venv/bin/csaf-analytics --help
.venv/bin/csaf-analytics report --help
.venv/bin/csaf-analytics phase1 --help
.venv/bin/csaf-analytics cohorts --help
.venv/bin/csaf-analytics kev --help
.venv/bin/csaf-analytics ledger --help
```

Phase 0 processes one advisory. Phase 1 discovers the latest CPU, CSPU and Security
Alert initially published in the last N days and calls the same generator:

```sh
# Live Oracle discovery and threat enrichment: requires network access.
.venv/bin/csaf-analytics phase1 --days 30 --cohorts
```

Phase 1 defaults to `phase1-reports/<timestamp>_<run-id>/` relative to the working
directory. Override it with `--output-dir`. `--cohorts` generates a sibling cohort
report for each newly generated advisory bundle. `--offline` disables online
**enrichment only**; Phase 1 discovery and CSAF downloads still require the network.
For a fully offline first run, use the demo above. NVD live enrichment uses
`NVD_API_KEY` from the environment; never put API keys in repository files.

See the [analytics guide](csaf-analytics/README.md) for all report options and
[cohort guide](csaf-analytics/docs/risk-cohort-view.md) for filtering and PDF/CSV
exports. Reports are fixed snapshots of their data and applied policy.

## Repository structure

| Path | Purpose |
| --- | --- |
| `csaf-analytics/src/csaf_analytics/` | Shared extraction, enrichment, priorities, orchestration and report rendering |
| `csaf-analytics/tests/` | Offline Python and Node-backed behavior tests |
| `csaf-analytics/examples/offline/` | Small, synthetic onboarding inputs and expected results |
| `scripts/demo_reports.py` | Offline advisory/cohort generation and verification |
| `apex/` | APEX source fragments and application exports; separate manual deployment |
| `database/` | Ordered Oracle installation and validation scripts |
| `docs/` | Product, architecture, development and operational documentation |

[Baseline scope](docs/development/baseline-scope.md) identifies supported tools,
legacy areas and local-only features deferred from this baseline. Do not assume a
feature exists in the checkout because it exists in another developer's workspace.

## More documentation

- [Contributor setup, tests and builds](CONTRIBUTING.md)
- [Agent instructions](AGENTS.md)
- [Source and runtime layout](csaf-analytics/docs/repository-layout.md)
- [Report data and priority policy contract](csaf-analytics/docs/report-data-schema.md)
- [APEX artifacts](apex/README.md) and [database scripts](database/README.md)
- [Documentation index](docs/README.md)

Generated data, environments and report output must remain outside source commits.
The APEX shared stylesheet source is `apex/static/dashboard.css`; exported files
are snapshots. APEX/database deployment is not part of the Python build.
