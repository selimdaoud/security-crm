# Contributing to Security CRM

This baseline supports the published CSAF advisory/cohort tools. Read the
[scope inventory](docs/development/baseline-scope.md) before relying on local-only
applications or experiments. All commands below run from the repository root.

## Requirements and setup

- Python 3.10+; Python 3.11 is used for baseline verification.
- Node.js on `PATH` for JavaScript behavior and syntax tests. Without it, those
  tests are skipped; check the unittest summary rather than assuming coverage.
- A modern browser for standalone HTML and browser print-to-PDF.
- Network access to install dependencies; tests and the synthetic demo are offline.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e './csaf-analytics[cohorts]'
.venv/bin/python -m pip install 'setuptools>=68' wheel
.venv/bin/csaf-analytics --help
.venv/bin/python scripts/demo_reports.py
```

The `cohorts` extra installs PyYAML. There is no npm installation, frontend build,
Oracle Database, API key, or editable customer configuration needed for this path.
Keep `.venv` and output files ignored. Runtime dependency ranges are declared in
`csaf-analytics/pyproject.toml`; a fully locked development environment is deferred.

## Tests

```sh
.venv/bin/python -m unittest discover -s csaf-analytics/tests -v

# Focused examples
.venv/bin/python -m unittest discover -s csaf-analytics/tests -p 'test_phase1.py' -v
.venv/bin/python -m unittest discover -s csaf-analytics/tests -p 'test_priority_policy.py' -v
.venv/bin/python -m unittest discover -s csaf-analytics/tests -p 'test_cohort*.py' -v
.venv/bin/python -m unittest discover -s csaf-analytics/tests -p 'test_offline_example.py' -v
```

Tests use synthetic data or local fixtures. Do not make live feed availability or
NVD credentials prerequisites for a regression suite. For UI changes, also open a
newly generated report and exercise the relevant interactions in a browser.
Database/APEX changes require their own documented validation; Python tests do not
verify deployment into Oracle Database.

## Build and verify the installed wheel

```sh
# Isolated output and environment; do not activate or reuse an editable install.
CSAF_CHECK_DIR="$(mktemp -d /tmp/security-crm-check.XXXXXX)"
.venv/bin/python -m pip wheel --no-build-isolation --no-deps ./csaf-analytics --wheel-dir "$CSAF_CHECK_DIR/wheels"
python3 -m venv "$CSAF_CHECK_DIR/venv"
"$CSAF_CHECK_DIR/venv/bin/python" -m pip install "$CSAF_CHECK_DIR"/wheels/csaf_analytics-*.whl 'PyYAML>=6.0,<7'
"$CSAF_CHECK_DIR/venv/bin/csaf-analytics" --help
"$CSAF_CHECK_DIR/venv/bin/python" scripts/demo_reports.py --output-dir "$CSAF_CHECK_DIR/reports"
```

The second environment imports the package and its resources from the installed
wheel. It does not have the source tree on `PYTHONPATH` and is not an editable
install. The demo validates known priorities, counts, complete synthetic
enrichment, and unchanged advisory bundle hashes after cohort generation. Open
its advisory and cohort HTML files using the paths in `demo-summary.json`.
Fresh environments need network access for dependency installation. For an
air-gapped machine, prepare a wheelhouse and use pip's `--no-index --find-links`
options; no live feeds are necessary to run the demo or tests.

## Code and contribution boundaries

Follow [AGENTS.md](AGENTS.md) for repository structure and coding conventions.
Keep changes focused; add behavior tests for priority, extraction, selection or
export changes. Preserve unknown evidence, finding-level score boundaries and
immutable output bundles. Include package resources whenever new YAML, CSS,
JavaScript or templates are added.

Review `git status`, `git diff --check` and the staged diff. Never use `git add .`
without inspecting unrelated local work and runtime data. Test the staged changes
in a clean checkout before publishing a release. State which tests ran, which
were skipped, and whether browser or network checks remain unverified.

The first baseline does not add CI, a task runner, formatting tools, broad code
refactoring, or YAML-driven priority configuration. These are separate stages.
