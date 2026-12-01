# Candidate risk-cohort view

Install YAML support in a project virtual environment (the other Phase 0
commands retain their standard-library-only dependencies):

```sh
python3 -m venv csaf-analytics/.venv
csaf-analytics/.venv/bin/python -m pip install './csaf-analytics[cohorts]'
```

Build a standalone HTML view from an existing schema-8 Phase 0 output bundle:

```sh
csaf-analytics/.venv/bin/python csaf-analytics/cohort_report.py \
  csaf-analytics/var/reports/20261103T103506Z_cpuoct2026csaf_versionranges \
  --output-dir csaf-analytics/var/reports/cohorts-cpuoct2026
```

Open `cohort-view.html` in the destination directory. No server, network calls,
API credentials are needed to open it. Generation requires the PyYAML extra.
The destination also contains `cohort-data.json`, `cohort-memberships.csv` and
an exact copy of the applied catalogue, `cohort-rules.yaml`. Input files and their
SHA-256 hashes are recorded; the original bundle is not modified.

Report headers show the saved generation timestamp in UTC, separately from the
enrichment observation date. Opening an existing report does not change that
timestamp. The PDF export additionally records when the printable document was
generated.

## Editing the rules

The default catalogue is
`src/csaf_analytics/rules/oracle-cohorts.yaml`, bundled with the Python package.
It contains:

- `schema_version`: configuration format, currently `2`; format `1` remains supported.
- `rule_version`: catalogue revision; increment it when changing rules or questions.
- `cohorts`: stable IDs, titles, exposure questions, checks and refinement flags.
- `extraction`: case-insensitive description patterns for protocols, access
  vectors, privileges and interaction. Existing structured CVSS metrics take
  precedence; the first matching fallback pattern wins.
- `rules`: ordered assignments with stable rule IDs. `when.access_vector` is a
  list of exact CVSS values. Format 2 also supports `privileges`, `interaction`,
  `description_matches` and `component_matches`. Protocol remains an optional
  condition for custom/legacy catalogues. Conditions across fields use AND;
  patterns within one field use OR. Description/component patterns require
  explicit feature evidence for role-specific cohorts.
- `fallback_cohort`: the review cohort used when no assignment rule matches.

For example:

```yaml
rules:
  - id: scenario-incoming-component-no-auth
    when:
      access_vector: ["N"]
      privileges: ["N"]
      component_matches: ["^HTTP Listener\\b"]
    cohort: incoming-no-auth
```

The first matching assignment wins, so keep feature/role-specific rules before
generic access-condition rules. The default experiment uses exposure scenarios,
not protocol groups. The legacy protocol catalogue remains available through
`--rules src/csaf_analytics/rules/oracle-cohorts-protocol-v1.yaml` when run from
the `csaf-analytics` directory. All referenced cohorts must exist. Unknown fields,
duplicate YAML keys or rule IDs, unsupported versions/metrics and invalid
regular expressions are rejected before report files are written. The loader
uses safe YAML loading; executable tags are rejected.

Use `--rules path/to/custom.yaml` to select another catalogue. Changes take
effect on the next generation; an existing HTML report is a fixed snapshot.
Each finding records its assignment `rule_id` (`fallback` for the review
fallback). The catalogue version is shown in the HTML. Its SHA-256 fingerprint is
retained in the JSON. Customer-assessment input remains absent.

## Assessment method

These are provisional groups for shared deployment and access questions.
They are neither vendor-approved cohorts nor confirmed customer exposure.

Membership is assigned to affected **product findings**, not globally to a CVE.
The rules prefer the finding's CVSS access vector, then narrowly matched access
wording in its description. The protocol is retained as a technical attribute.
Specific receiving, outgoing, client or management roles require explicit
description/feature evidence. Without it, findings are provisionally grouped by
required privileges or human interaction, with the role left to clarify.
Local, adjacent-network and physical access have separate questions. See
[the decision journal](cohort-design-decisions.md) for the rationale, observed
limits, baseline comparison and rollback procedure.
Missing evidence goes to an explicit review queue. Component names alone never
establish an access path. Each assignment retains its evidence and origin.

The view retains per-finding privilege and interaction requirements, marking
missing information unknown. A CVE may occur in more than one cohort, so cohort
CVE counts are not additive. The existing report's CVE priorities and dated
enrichment are copied without recalculation. A priority can reflect another
finding for that CVE outside the selected cohort. The view does not collect
customer assessments, change priorities or create VEX declarations.

Known-not-affected findings are excluded. CVEs with both affected and
not-affected declarations remain visible for their affected findings. The
view shows the source report's VEX summary, rather than inferring that all
versions or customer assets are affected or unaffected.

## Using the view

1. Select a candidate cohort and review its question and refinement checks.
2. Filter by CVE/component/product, source priority or product family.
3. Expand a product family, then a product/version group, to view its CVEs,
   ordered by source priority. Family summaries count distinct CVEs and products
   within the current filters. The same CVE can affect several versions; the
   overall CVE total remains deduplicated. CVE lists are paginated independently
   within each product/version group.
4. Expand a CVE for status, assignment evidence, original descriptions and
   vendor remediation links within that product/version. The CVSS summary uses
   the highest available finding score within that version, not the maximum
   score across other products. Missing version labels stay explicit and entries
   with different CSAF product IDs are kept separate when their version is unknown.
5. Export the filtered findings as CSV.

## Product/version filters and exports

Click **Filter products / versions**. The picker lists products from this report,
with a checkbox for each published version range. Select a family's checkbox to
select or clear **all products and versions in that family** in one click,
including versions hidden by the current search. A partially selected family
shows an indeterminate checkbox. Other families keep their existing selections.
Select a product to check all its currently shown versions, or choose individual
ranges across several products. Product checkboxes show a partial-selection state when appropriate.
Search can match product, family or version; checked versions remain selected
when the search changes. **Select all versions** checks the entire catalogue;
**Select shown versions** adds only the search results.

Click **Apply filter** to use the selection throughout the cohort view. Counts,
cohort cards, family lists and product/version drill-down reflect this scope.
The scope remains in memory while browsing cohorts. **Show all versions** resets
only this product/version scope. An empty applied selection shows no findings;
it never silently expands to all products. Closing the picker without applying
it leaves the existing scope unchanged. This version does not store named
presets or persist filters across page reloads.

**Export selected products PDF** opens the same picker with the current scope
preselected. Click **Generate PDF**, then choose **Save as PDF** in the browser
print dialog. Generating the PDF also applies that selection to the view. If
automatic printing is unavailable, use **Save as PDF / Print** in the new tab.
If the browser blocks or cannot open the new window, the report displays an
embedded preview instead. Wait for the document-ready message, then use its
**Save as PDF / Print** button. Closing the preview returns to the report.

PDF includes the selected product/version pairs across all their cohorts;
other versions of those products are excluded. Main-page text, priority and
family filters do not further narrow this cross-cohort PDF. Its order is
**cohort → product → CVE → product/version finding**. Each finding includes its
own description, component, version, status, CVSS score and vector. Missing
values remain missing. The export records the advisory, observation date,
generation timestamp, batch and rule version and performs no network requests.

The opening table of contents links to each cohort included in the selected
scope. Empty cohorts are omitted; page numbers are not estimated by the browser
print template.

**Export filtered findings CSV** uses the open cohort's visible scope: selected
product/version pairs plus the current text, priority and family filters. It
includes CVSS score and vector columns and is disabled when no findings match.

The four animation prototypes expose the same filter/export controls in their
main toolbar and assessment window. The pre-PDF reference report remains in
`cohort-view-before-pdf.html` alongside the current report.

Hover over a CVSS 3.0 or 3.1 vector parameter, or focus it with the keyboard,
to see its full metric name and value (for example, `AV:N` means
“Attack Vector: Network”). This applies to assignment evidence and original
finding descriptions. Labels follow the
[FIRST CVSS 3.1 specification](https://www.first.org/cvss/v3.1/specification-document).
Unknown parameters or values are identified rather than guessed; other vector
versions remain plain text.

Exposure questions and refinement checks remain available as guidance.
The view has no customer-assessment form, browser storage or assessment export.
The filtered CSV export contains only matching findings in the selected cohort.
The original bundle and standalone report remain unchanged.

## Product-specific descriptions

Phase 0 now matches Oracle descriptions to each product rather than copying the
first description on a CVE to every product. Matching uses explicit product
names, product lists and version labels in the description, with component
context and exact declared versions used to distinguish multiple candidates.
Generic unscoped notes retain the existing category precedence. Multiple matching
component descriptions are retained together, with the individual notes stored
as JSON in the additive `description_candidates` findings CSV column.

Component names and description-based CVSS fallback are extracted only after
that match. Entries with several matching descriptions retain their product-scoped structured
scores. Description-based CVSS fallback is disabled for these entries, so no
component's score or vector is copied to another. All matching descriptions and
component names remain visible in the report and PDF export.

The October example above uses the corrected bundle. The original October 21
bundle is preserved for audit; regenerating a cohort view directly from that
old bundle will still use its old extracted findings. The corrected bundle
reuses the October 21 enrichment snapshot without calling external feeds.
For a multi-component entry, each description is classified independently using
the same YAML catalogue and product-scoped CVSS metrics. Cohort assignment is
accepted only when all descriptions establish the same cohort and access vector.
Otherwise the finding remains in the review cohort. Differing privilege or
interaction requirements remain unknown rather than inheriting the first note.
The scenario experiment is recorded as `classification_version: 3` and YAML
`rule_version: 2`. The protocol catalogue remains at rule version 1. Each note
is evaluated with its own component label; combined labels cannot establish a
role for all components.

For example, CVE-2026-69248 and CVE-2026-69249 each have Core (Cryptography) and
Microservices (pyca-cryptography) descriptions for Unified Assurance. Both notes
explicitly describe unauthenticated HTTP network access. In the scenario
experiment they share the provisional network-without-privileges cohort because
the actual feature role is not established; the legacy catalogue assigns web. Neither has a supplied CVSS score/vector; those fields remain missing.

## Animation proposals

Generate four separate interactive prototypes and a comparison page from the
existing report, without modifying it:

```sh
python3 csaf-analytics/preview_cohort_animations.py \
  csaf-analytics/var/reports/cohorts-cpuoct2026/cohort-view.html \
  --output-dir csaf-analytics/var/reports/cohorts-cpuoct2026/animations
```

Open `animations/index.html` to compare card expansion, a side panel, a centered
spotlight and a rising workspace. Each standalone HTML file starts with the
cohort cards in the center. Selecting a card opens the current assessment and
its product-family/CVE drill-down; closing it restores the selector and keyboard
focus. Use the back button, Escape or a click outside the window to close it.
These prototypes do not add a customer-assessment form.

The original report's data, typography, colors, exports and tooltips are reused.
The generator records the original HTML's SHA-256 and verifies that it remains
unchanged. It requires only the Python standard library. The prototypes target
modern browsers with native dialog and Web Animations support; manual popovers
keep the card-expansion clone above the modal. Reduced-motion preferences skip
the transitions. Automated checks cover JavaScript syntax and open/close state
transitions; browser rendering and native focus behavior require visual review.

## Editable report assets

HTML templates, CSS and JavaScript are under
`src/csaf_analytics/reporting/templates/` and `reporting/static/`. Python loads
these package resources and embeds them into the standalone report; editing
assets takes effect at generation time. The motion experiment is under
`src/csaf_analytics/experiments/`. Legacy launchers remain available. See the
[layout guide](repository-layout.md) for canonical paths and migration commands.
