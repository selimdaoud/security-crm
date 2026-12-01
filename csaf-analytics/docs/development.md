# Development guide

Use [CONTRIBUTING.md](../../CONTRIBUTING.md) as the maintained source for setup,
offline tests, wheel building and clean installed-package verification. Commands
there run from the repository root. The [offline example](../examples/offline/README.md)
generates both reports from small synthetic inputs without network access.

The package supports Python 3.10+ and uses the standard library for the core
advisory pipeline; cohort generation requires the optional PyYAML extra. Node.js
is required to execute the JavaScript behavior/syntax checks rather than skip them.

`phase0.py` is the orchestrator. Extraction, network access, enrichment, priority
and aggregation logic, and rendering are separate modules. Templates and static
assets are packaged resources. See [the layout guide](repository-layout.md) and
[baseline scope](../../docs/development/baseline-scope.md) before relying on
workspace-specific migration tools or unpublished commands.

Keep English identifiers and documentation, synthetic test fixtures, immutable
report snapshots and ordered database migrations. Read [AGENTS.md](../../AGENTS.md)
for additional coding and evidence-handling conventions. No CI, formatter or
YAML-driven priority-policy migration is introduced by this baseline.
