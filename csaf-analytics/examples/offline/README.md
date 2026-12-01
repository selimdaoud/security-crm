# Fully offline synthetic example

All product names, CVE identifiers, scores and threat-feed records here are test
data. They do not describe an Oracle advisory, real exploitation, or customer
exposure. `example.invalid` URLs are placeholders and must not be fetched.

From the repository root, after installing `./csaf-analytics[cohorts]`:

```sh
.venv/bin/python scripts/demo_reports.py
```

The script uses the installed package's actual Phase 0 and cohort generators. It
never downloads sources, calls external enrichment APIs, or reads credentials.
All enrichment files are explicitly supplied with `offline=True`. Its synthetic
observation time is fixed to 2026-01-01 UTC; this is not the current feed date.
Each invocation creates a distinct `demo-*` directory under
`csaf-analytics/var/reports/demo/`; `--output-dir DIR` overrides that parent.

| File | Purpose |
| --- | --- |
| `democsaf.json` | Two synthetic CVEs, two affected product entries and one not-affected entry |
| `epss.json` | Local synthetic probabilities and percentiles |
| `kev.json` | Synthetic KEV membership for the job runner CVE |
| `nvd.json` | Local records with no exploit-tagged references |
| `expected.json` | Semantic checks maintained with the fixture |

Expected results: schema 8, policy 4, 3 findings, 2 affected findings, 2 affected
CVEs and 2 cohorts. `CVE-2099-0001` is P2 from critical network exposure;
`CVE-2099-0002` is P1 from the synthetic KEV membership. The not-affected product
entry is excluded from cohort membership.

Each generated run includes an advisory bundle, a sibling cohort directory and
`demo-summary.json` with report paths and verified counts. The script checks source
bundle hashes after cohort generation and exits with an error on unexpected data.
Keep generated HTML outside this fixture directory. When intentionally changing
policy, review fixture expectations rather than updating them blindly.
