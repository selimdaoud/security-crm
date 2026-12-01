# Baseline validation record

Validated on 1 December 2026 against the published tools based on commit
`0d85a97`, plus this clean-clone baseline change.

## Environment

- macOS ARM64, Python 3.11.9, Node.js 25.5.0.
- Build prerequisites: setuptools 70.3.0 and wheel 0.43.0.
- Cohort dependency: PyYAML 6.0.1.
- No Oracle Database, NVD key, real feed download, or customer data required.

The package index was unreachable from this execution environment. Dependency
installation was therefore verified with a temporary local wheelhouse made from
already installed declared packages. PyYAML was repacked as a pure-Python wheel
without the installed distribution's incompatible optional C extension. These
validation wheels are not repository files or a proposed dependency distribution.
Normal online dependency download remains unverified here; contributor instructions
also explain how to supply an offline wheelhouse.

## Checks

- Fresh virtual environment: editable installation from the baseline source,
  with dependencies installed locally and no source-checkout environment reused.
- Offline analytics suite: 100 tests passed, including Node-backed behavior tests.
- Synthetic demo: both advisory and cohort reports generated; 3 findings,
  2 affected findings/CVEs, 2 cohorts, one P1 and one P2 verified.
- Packaging: wheel built with the declared setuptools backend and package assets.
- Second empty virtual environment: wheel and PyYAML installed without an editable
  project. Isolated Python imports confirmed both packages came from that environment.
- The synthetic demo ran from outside the repository with isolated Python (`-I`),
  exercising packaged rules, templates and scripts and verifying original bundle hashes.
- `report`, `phase1`, `cohorts`, `kev`, and `ledger` help commands succeeded from
  the wheel environment. No live discovery was invoked.
- Maintained onboarding-document links, test paths and Markdown fences checked.

The final baseline commit is also checked in a separate clean local clone. See
[CONTRIBUTING.md](../../CONTRIBUTING.md) to repeat the workflow; generated artifacts
are deliberately not committed. Browser print layout, live Oracle discovery,
live enrichment and APEX/database deployment are outside this baseline check.
Python versions other than 3.11 have not been exercised in this validation.
