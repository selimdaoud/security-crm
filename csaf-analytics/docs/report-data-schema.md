# Report Data Contract

`report-data.json` is the versioned read model consumed by the generated
`report-<advisory>.html` and by
the planned APEX reporting pages. It is derived data, not the canonical source
of every product/CVE fact.

## Current version

The current `schema_version` is `8`. English is the default presentation
language.

Version 8 adds four provider-facing business priorities to CVE, product, and
nested product-version records. `priority_code` contains `P1` through `P4` and
`priority_label` contains the corresponding descriptive label. The detailed
numeric `tier` remains available for deterministic ordering and policy audits.
An EPSS percentile at or above 0.95 now contributes to P2 under prioritization
policy version 2.

Version 7 made component-level VEX aggregation explicit in the product view.
Each grouped product exposes `vex_only_cves` for CVEs with a not-affected
declaration and no affected declaration among the represented CSAF product
entries. `mixed_status_cves` identifies CVEs that are affected in at least one
entry but not affected in another. Nested `versions` identify the corresponding
CSAF product ID and component context.

Top-level sections are:

| Property | Purpose |
|---|---|
| `schema_version` | Renderer compatibility contract |
| `prioritization_version` | Business-priority and decision-tier policy version |
| `batch_id` | Execution identity |
| `execution_started_at` | UTC generation timestamp |
| `advisory` | Vendor, reference, revision, dates, URL, and source hash |
| `observation_date` | Enrichment observation date |
| `source_statuses` | EPSS, KEV, and NVD health |
| `kpis` | Report-level counts |
| `cves` | CVE decision view |
| `products` | Product view with nested versions |
| `aggregates` | Product-family, component, age, and VEX aggregates |
| `data_quality` | Pipeline quality controls |

## Compatibility

Consumers must check `schema_version` before rendering or extracting metrics.
Historical JSON is immutable. A future schema change increments the version and
must either retain renderer compatibility or provide an explicit migration.

## Source-of-truth boundary

The report model is sufficient to reproduce the generated report and extract
the metrics represented by its schema. It does not retain every row-level field
and relationship from `findings.csv` and `enrichment.csv`; those files remain
part of the target APEX import bundle.

Detailed product and CVE field definitions currently follow the implementation
in `src/csaf_analytics/phase0.py`. Formal JSON Schema files can be introduced in
a later contract-hardening step.

## Multiple component descriptions in source findings

The findings CSV has an additive `description_candidates` column. When several
Oracle descriptions match the same product entry, this column contains a JSON
array of the original notes. `description` preserves those notes separated by
blank lines; component labels include all matched components. Structured scores
remain scoped to the product ID, and a description-based score/vector fallback
is used only when exactly one description matches. Historical bundles do not
contain this column and remain readable. This is a findings-level extension;
the report JSON schema remains version 8.


## Prioritization policy version 4

P1 remains KEV membership or EPSS probability >= 70%. Existing P2 exploit-reference
and high-EPSS-percentile rules take precedence over a new technical P2 floor:
an affected finding must have CVSS score >= 9.0 and <= 10.0, with
`AV:N/AC:L/PR:N/UI:N` in its own CVSS 3.0 or 3.1 vector. Missing, unsupported or
duplicate required vector metrics do not satisfy this rule. Scope change is not
required. P2 is labelled **High Remediation Priority**, because technical exposure
can justify it independently of observed exploitation signals.

The new rule is detailed tier 6. The prior P3 technical conditions move to tiers
7 (other critical pre-auth), 8 (pre-auth) and 9 (scope changed); the standard cycle
moves to tier 10/P4. P1 remains tier 1 and existing P2 signal tiers 3–5 retain
their meaning. This is a policy version change; the report schema stays at 8.

`critical_network_exposure` is an additive boolean on affected CVE rows.
A CVE qualifies when at least one of its affected
findings independently meets every condition; scores and metrics from different
findings are never combined. Each product/version entry uses its own finding,
so a CVE can be P2 overall while another affected product entry remains P3/P4.
Known-not-affected findings cannot trigger promotion. Cohort reports inherit the
source report's priorities and policy version. Existing snapshots remain unchanged
until regenerated; this policy does not confirm exploitation or customer exposure.
