# Agent guidance for Security CRM

## Scope and repository orientation

This file applies throughout the repository. Follow any more specific
`AGENTS.md` in the directory being changed. Keep work within the user's request;
the roadmap below is context for future implementation, not an instruction to
start it automatically.

Read `README.md` and the relevant component documentation before changing code.
Most CSAF work belongs in `csaf-analytics/`. The APEX application, database
installation scripts, and `oracle-component-impact/` have separate concerns.
Documentation, code comments, identifiers, and report text are written in English
unless the user requests another language.

## Repository structure

```text
.
├── AGENTS.md                       # Repository-wide agent instructions
├── README.md                       # Entry point and component links
├── apex/
│   ├── components/                 # Editable page SQL/HTML fragments
│   ├── static/                     # Shared APEX stylesheet source
│   └── exports/                    # Current and historical APEX exports
├── database/sed-dashboard/          # Ordered Oracle schema/package scripts
├── csaf-analytics/
│   ├── pyproject.toml              # Python package, extras, entry points, assets
│   ├── csaf_phase0.py              # Legacy advisory-report launcher
│   ├── csaf_phase1.py              # Discovery and batch orchestration launcher
│   ├── cohort_report.py            # Standalone cohort-report launcher
│   ├── src/csaf_analytics/
│   │   ├── phase0.py, phase1.py     # Advisory pipeline orchestration
│   │   ├── extraction.py           # Product-scoped CSAF findings
│   │   ├── enrichment.py, network.py # Threat feeds and bounded HTTP access
│   │   ├── report_model.py         # Priorities, aggregation, saved read model
│   │   ├── cohorts.py, cohort_*.py  # Membership, selection, PDF support
│   │   ├── rules/                 # Bundled cohort YAML catalogues
│   │   └── reporting/             # Renderers, templates, CSS, vanilla JS
│   ├── tests/                      # Python tests and Node-backed JS checks
│   ├── docs/                       # Contracts, methodology, operations
│   ├── database/                   # Separate CSAF import schema/migrations
│   ├── case-management/            # Local ledger and case workflows
│   ├── experiments/                # Optional report prototypes
│   ├── var/                        # Local inputs, reports, cache, state
│   └── phase1-reports/             # Default runs when invoked from this folder
├── docs/                           # Product, architecture, operations, handoff
└── scripts/                        # Offline synthetic report demonstration
```

Independent applications and experiments may exist only as local changes; consult
`docs/development/baseline-scope.md` before integrating them. Generated
runtime paths are not source files. APEX's editable sources are the relevant
component fragments and `apex/static/dashboard.css`; do not treat generated
application exports as the primary editing location.

## Coding standards

### Python

- Target Python 3.10+ and use four-space indentation. Use `snake_case` for
  functions/variables, `PascalCase` for classes, and `UPPER_SNAKE_CASE` for constants.
- Add type hints to new public functions and short docstrings for behavior or
  contracts that are not obvious. Match the surrounding module's conventions.
- Keep extraction, HTTP access, enrichment, policy evaluation, aggregation,
  rendering, and CLI orchestration separate. Reuse shared functions across
  phases; do not copy the same rule into different pipelines.
- Prefer the standard library. Declare any necessary dependency or optional
  extra in `pyproject.toml`; do not rely on a developer's installed packages.
- Use `pathlib.Path`, explicit text encodings, context managers, deterministic
  ordering, and timezone-aware UTC timestamps for saved execution metadata.
- Validate inputs before writing outputs. Catch expected exceptions at an
  appropriate boundary, preserve useful error context, and distinguish partial
  failures from complete success. Never silently replace missing evidence.
- Keep CLI launchers thin and preserve existing command-line and saved-data
  contracts unless the requested change explicitly revises them.

### JavaScript, CSS, and templates

- Use the existing vanilla JavaScript/CSS approach; these reports have no npm
  build or runtime framework requirement. Do not introduce a bundler for a small
  report change.
- Edit source assets under `reporting/static/` and `reporting/templates/`, then
  regenerate a report. Do not patch embedded JavaScript in a generated report
  as the only implementation of a fix.
- Escape untrusted text in HTML templates, use `textContent` for plain DOM text,
  and validate external link schemes. Keep scores scoped to the displayed entry.
- Preserve keyboard access, labelled controls, visible focus, readable contrast,
  responsive layouts, and tri-state selection behavior. Do not use colour alone
  to communicate priority or selection.
- Keep browser interaction tests focused on real handlers and observable
  behavior, including empty selections, cancellation, and PDF fallback paths.

### SQL, configuration, and change scope

- Add database changes as ordered migration scripts in the owning component.
  Review numbered scripts and their prerequisites; do not execute the entire
  database folder as an automatic build step.
- Load YAML safely and validate its structure before use. Keep configuration
  format versions, policy versions, and saved report schema versions distinct.
- There is no configured repository-wide formatter or linter. Follow adjacent
  code style and avoid unrelated formatting changes or new mandatory tooling.

## Working safely in this repository

- Inspect `git status` before editing. Preserve existing local edits and avoid
  staging unrelated files or generated reports.
- Include required modules, templates, static assets, rules, and packaging
  configuration when delivering a feature. Verify a clean snapshot rather than
  relying on untracked files in the working tree.
- Keep credentials in the environment. Never include API keys, authentication
  data, or private customer inputs in code, logs, tests, or commits.
- Preserve source bundles and existing report snapshots. Generate a new output
  when recalculating priorities or changing an existing report's presentation.
- Use synthetic fixtures or saved public snapshots for automated tests. Keep
  network downloads separate from deterministic regression tests.

## CSAF architecture and current behavior

- `csaf-analytics/src/csaf_analytics/phase0.py` orchestrates extraction,
  enrichment, and advisory bundle generation. `csaf_phase0.py` is its launcher.
- `phase1.py` discovers Oracle advisories and calls the same Phase 0 generator.
  Its defaults are 30 days and `phase1-reports/<timestamp>_<run-id>/`, relative
  to the working directory. Preserve `--output-dir` overrides.
- Phase 1 selects the latest final CPU, CSPU, and Security Alert initially
  published within the inclusive rolling UTC window. A revision date alone does
  not make an older advisory newly eligible.
- `--cohorts` generates a separate cohort report beside each newly created
  advisory bundle. `--cohort-rules` configures cohort membership, not priorities.
- `report_model.py` contains the shared priority policy. `_decision_tier()`
  determines the detailed tier and reason; `_business_priority()` maps the tier
  to P1–P4 and its label. `constants.py` currently declares policy version 4.
- `cohorts.py` inherits saved priorities and enrichment from a schema-8 bundle.
  Cohort generation does not independently recalculate priority.
- `reporting/` contains packaged templates and static assets. Generated HTML is
  standalone and must work without a server or external runtime assets.

Keep scores and attack metrics scoped to the same affected finding. A CVE may
inherit a higher priority from one finding while another product/version remains
lower priority. Known-not-affected findings must not promote a CVE. Unknown or
failed enrichment must remain distinguishable from a negative result.

Cohort guidance should use readable explanatory sentences, with deployment
conditions to verify rather than assertions about a customer's exposure.
Preserve family-level product/version selection, partial checkbox states, and
shared filtering/export scope. Keep EPSS/CVSS score boxes with normal-size,
regular-weight values. PDF export must retain its in-page fallback when a new
window cannot be opened.

## Future priority configuration

The shared executable policy is still Python policy v4. Do not start a migration
implicitly. When requested, follow `docs/development/yaml-priority-policy-plan.md`
and preserve the default policy's decisions, ordering and explanations.

## Setup, test, and build commands

Commands run from the repository root. Full clean-install and wheel checks are
in `CONTRIBUTING.md`; keep that guide authoritative for the onboarding sequence.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e './csaf-analytics[cohorts]'
.venv/bin/python scripts/demo_reports.py
.venv/bin/python -m unittest discover -s csaf-analytics/tests -v
.venv/bin/python -m unittest discover -s csaf-analytics/tests -p 'test_phase1.py' -v
.venv/bin/python -m unittest discover -s csaf-analytics/tests -p 'test_cohort*.py' -v
.venv/bin/python -m pip install 'setuptools>=68' wheel
.venv/bin/python -m pip wheel --no-build-isolation --no-deps ./csaf-analytics --wheel-dir dist
node --check csaf-analytics/src/csaf_analytics/reporting/static/cohort-pdf.js
```

Python 3.10+ and the PyYAML cohort extra are required for the complete report path.
Node.js must be available to execute JavaScript checks rather than skip them.
Installation can use network access; tests and the synthetic demo must not.
No database or private customer source is required for the baseline.

### APEX and database checks

There is no repository-wide APEX/SQL build command. Follow `apex/README.md`,
`database/README.md`, and the owning component's installation/migration guide.
`database/sed-dashboard/12_validation_queries.sql` contains manual validation
queries for an appropriately prepared test database. Do not substitute Python
unit-test success for database or deployed-APEX validation.

## Validation and delivery

Run targeted tests while iterating and the relevant regression suite before
completion. For report changes, verify the generated artifact; exercise selection
and PDF printing in a browser when access is available. Report browser or network
checks that could not be completed rather than claiming they passed. For a
documentation-only change, check paths, command context, and Markdown rather than
running unrelated application tests.

For Git delivery, inspect `git diff --cached --check` and the staged diff, exclude
unrelated edits and runtime data, and verify that the staged snapshot works
independently. Summarize the result, checks performed, and any remaining limits.

Useful references:

- `csaf-analytics/README.md`
- `csaf-analytics/docs/report-data-schema.md`
- `csaf-analytics/docs/risk-cohort-view.md`
- `csaf-analytics/docs/cohort-design-decisions.md`
