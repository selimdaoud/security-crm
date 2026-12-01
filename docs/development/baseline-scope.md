# Clean-clone baseline scope

This inventory separates the published developer baseline from local-only work.
No deferred files were deleted or incorporated indiscriminately to make a local
workspace appear clean.

## Included and verified

- CSAF Phase 0 extraction, local/online enrichment, priority policy v4, and
  standalone advisory reports.
- Phase 1 Oracle discovery and per-advisory cohort generation. Discovery remains
  online; its regression tests use local responses.
- Cohort membership, readable guidance, product/version and family selection,
  CSV export, PDF rendering and blocked-window fallback.
- Existing Oracle KEV report and advisory-ledger commands. Their published
  implementations remain unchanged by the baseline work.
- Packaged YAML catalogues, templates, CSS and JavaScript required by these tools.
- A small synthetic, fully offline onboarding example with explicit expectations.
- Contributor and agent instructions that match files and commands in this clone.

The supported CLI commands are `report`, `phase1`, `cohorts`, `kev` and `ledger`.
The original `--url URL` invocation and existing script launchers remain available.
The synthetic demo verifies the advisory/cohort path, not live Oracle/feed access.

## Existing areas with separate validation

APEX exports, Oracle database scripts, OSINT/product-watch tools and the
case-management application already exist in the repository. They are retained,
but their deployment/integration is not exercised by the Python onboarding demo.
Read their own documentation and prerequisites before running them. Historical
reports and design notes are references, not claims that a feature is supported
by the current package CLI.

## Deferred local work

| Local work observed during inventory | Baseline decision |
| --- | --- |
| Oracle Component Impact investigation application | Separate application integration; excluded as requested |
| OpenCVE enrichment, product-family/KEV enhancements and their tests | Review as a coherent later feature with their dependencies |
| Expanded CLI commands `enrich-opencve`, `paths`, `migrate-layout`, `preview-cohorts` | Not advertised as supported commands here |
| Runtime-layout migration tooling and compatibility symlinks | No migration command or automatic migration in this baseline |
| Cohort animation prototypes and experiment files | Historical/local experiments; no animation launcher in this baseline |
| SBOM generator, SBOM output and operations guide | Separate tooling/documentation change |
| Patch-checker SQL, spreadsheet edits and legacy experiment moves/deletions | Retained in the original workspace for separate review |

These items may be useful, but they must not be dependencies of a successful
clean-clone installation or demo. Their absence is intentional, not an instruction
to import all untracked files. When integrating one, include its tests, packaged
assets, instructions and applicable data migrations together.

## Baseline acceptance

A clean checkout can create a virtual environment, install the declared package
and optional cohort dependency, run offline tests with Node.js available, build a
wheel, install it into a second empty environment, and generate both sample
reports with verified results. The only required network access for this sequence
is Python package installation. There is no dependency on another checkout,
private database, saved report, shell profile or API credential.
