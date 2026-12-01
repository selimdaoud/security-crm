# Published source and runtime layout

The published Python package lives under `src/csaf_analytics/`. `phase0.py` and
`phase1.py` orchestrate extraction and enrichment; `report_model.py` builds the
saved advisory view and applies priority policy. `cohorts.py` reads an existing
bundle and creates cohort output. Templates and static assets in `reporting/`
are packaged and embedded at generation time. Rules are packaged under `rules/`.

Tests live under `tests/`; the onboarding fixtures are under `examples/offline/`.
The repository-level `scripts/demo_reports.py` uses the installed package rather
than importing source files directly. The package can also be used from a wheel.

The source checkout's usual Phase 0 runtime root is `var/reports/phase0/` under
`csaf-analytics/`. Installed-package defaults can resolve relative to the working
directory; use an explicit `--output-dir` when a stable external location matters.
Phase 1 defaults to `phase1-reports/` in the current working directory. The offline
demo defaults to the checkout's `csaf-analytics/var/reports/demo/`. Each command
preserves existing bundles and creates a new run instead of overwriting one.
Generated output, environments, state and caches are not source files.

The published baseline has no `paths` or `migrate-layout` CLI commands and does
not require compatibility symlinks. Earlier workspace-specific migrations and
animation experiments mentioned in historical notes are not setup prerequisites.
See the [scope inventory](../../docs/development/baseline-scope.md) for deferred
features, and [CONTRIBUTING.md](../../CONTRIBUTING.md) for clean build commands.
