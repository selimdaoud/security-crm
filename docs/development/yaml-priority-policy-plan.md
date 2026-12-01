# YAML-based priority configuration plan

The YAML priority policy is not implemented yet. When asked to implement it,
follow this sequence:

1. Capture the existing policy's decisions on representative fixtures and saved
   advisories. Include detailed tiers, ordering, reasons, labels, P1 precedence,
   missing enrichment, mixed findings, and CVE-2026-114835.
2. Define a versioned YAML contract for ordered rules, supported evidence fields,
   comparisons, `all`/`any` conditions, labels, descriptions, reasons, fallback,
   and aggregation. Distinguish configuration-format and policy versions. Specify and validate the schema before replacing the current evaluator.
3. Create a bundled default catalogue that reproduces policy v4 exactly. Preserve
   the separate existing decision paths and detailed tiers rather than merging
   rules merely because they share a P1–P4 priority.
4. Add safe loading and strict validation. Reject duplicate keys/rule IDs,
   unknown fields or operators, invalid thresholds, unsafe YAML tags, invalid
   priority references, and incomplete definitions before generation starts.
   Do not evaluate arbitrary expressions or execute YAML content.
5. Replace hard-coded priority decisions with one shared evaluator used by both
   phases. Preserve finding-level evidence boundaries and explicit aggregation.
   Missing metrics do not satisfy a condition and must not become zero/false.
6. Generate HTML/PDF policy explanations from the applied configuration so labels
   and descriptions cannot drift from the executable rules. Cohort reports must
   continue to inherit the source report's decisions.
7. Provide a bundled default and a `--priority-rules path.yaml` override for both
   phases. Keep it separate from `--cohort-rules`. Save the exact applied policy,
   its version and SHA-256, plus matched rule IDs and reasons, in output provenance.
   Plan report-schema compatibility for any new required fields.
8. Compare old and YAML-driven results on the same saved inputs. Investigate every
   unexpected difference; verify packaging, Phase 0, Phase 1, product/version
   views, cohort inheritance, and HTML/PDF output. Document validation, policy
   editing, historical report behavior, and rollback.

Acceptance: the default YAML preserves current priorities, detailed ordering,
and explanations, while every new result identifies the applied policy and rule.
Any classification change beyond that migration requires an explicit user request.
