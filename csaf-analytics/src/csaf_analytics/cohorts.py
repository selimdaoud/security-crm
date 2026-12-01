"""Evidence-based candidate cohorts; no customer exposure or priority inference.

The original Phase 0 bundle remains immutable. Cohorts classify individual
affected findings, allowing one CVE to have several product-specific contexts.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .reporting.assets import asset_text
from .constants import AFFECTED_STATUSES
from .common import format_report_timestamp
from .extraction import _component_values
from .cohort_rules import load_rules
from .cohort_pdf import PDF_DIALOG, PDF_SCRIPT, PDF_STYLE
from .cohort_scope import SCOPE_SCRIPT

CLASSIFICATION_VERSION = 3


def classify(row: dict, rules: dict | None = None) -> dict:
    """Require agreement across descriptions of a multi-component finding."""
    rules = rules if rules is not None else load_rules()
    candidates = row.get("description_candidates") or []
    if isinstance(candidates, str):
        try:
            candidates = json.loads(candidates)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid description_candidates JSON in findings") from exc
    if not isinstance(candidates, list) or not all(isinstance(text, str) and text.strip() for text in candidates):
        raise ValueError("description_candidates must be a list of non-empty descriptions")
    if len(candidates) < 2:
        return _classify_description(row, rules)
    assignments = [_classify_description({**row, "description": text, "component_name": _component_values(text)[0]}, rules) for text in candidates]
    result = dict(assignments[0])
    agreed = len({(a["cohort_id"], a["access_vector"]) for a in assignments}) == 1 and result["cohort_id"] != rules["fallback_cohort"]
    if agreed:
        result["rule_id"] = " / ".join(dict.fromkeys(a["rule_id"] for a in assignments))
        result["scenario_evidence"] = " / ".join(dict.fromkeys(a["scenario_evidence"] for a in assignments if a["scenario_evidence"]))
        result["assignment_source"] = "description_consensus"
        result["assignment_evidence"] = f"All {len(candidates)} product descriptions support this cohort. " + " / ".join(dict.fromkeys(a["assignment_evidence"] for a in assignments))
        result["protocol"] = " / ".join(dict.fromkeys(a["protocol"] for a in assignments if a["protocol"]))
    else:
        result.update(cohort_id=rules["fallback_cohort"], rule_id="fallback", access_vector="unknown", protocol="", scenario_evidence="", assignment_source="conflicting_descriptions", assignment_evidence="The product descriptions do not establish one shared access path. Review each description.")
    for metric in ("privileges", "interaction"):
        if len({a[metric] for a in assignments}) != 1:
            result[metric] = "unknown"
            result[f"{metric}_source"] = "conflicting_descriptions"
    return result


def _classify_description(row: dict, rules: dict) -> dict:
    """Prefer an explicit CVSS vector; use narrow Oracle prose fallbacks."""
    rules = rules if rules is not None else load_rules()
    extraction = rules["extraction"]
    description = row.get("description", "")
    vector = row.get("cvss_vector", "")
    # Lookahead avoids consuming separators shared by consecutive metrics.
    parts = dict(re.findall(r"(?:^|/)(AV|PR|UI):([A-Z])(?=/|$)", vector))
    av = parts.get("AV") or row.get("av", "")
    source = "cvss_vector" if parts.get("AV") else "finding_metric" if av else "unknown"
    match = re.search(extraction["protocol_pattern"], description, re.I)
    protocol = match[1].strip() if match else ""
    evidence = vector if parts.get("AV") else f"AV:{av}" if av else ""
    if not av:
        for entry in extraction["access_vector"]:
            found = re.search(entry["pattern"], description, re.I)
            if found:
                av, source, evidence = entry["value"], "description", found[0]
                break
    pr = parts.get("PR") or row.get("pr", "")
    ui = parts.get("UI") or row.get("ui", "")
    pr_source = "cvss" if pr else "unknown"
    ui_source = "cvss" if ui else "unknown"
    if not pr:
        for entry in extraction["privileges"]:
            if re.search(entry["pattern"], description, re.I):
                pr, pr_source = entry["value"], "description"
                break
    if not ui:
        for entry in extraction["interaction"]:
            if re.search(entry["pattern"], description, re.I):
                ui, ui_source = entry["value"], "description"
                break
    cohort, rule_id = rules["fallback_cohort"], "fallback"
    scenario_evidence = ""
    component = row.get("component_name") or _component_values(description)[0]
    for rule in rules["rules"]:
        condition = rule["when"]
        values = {"access_vector": av, "privileges": pr or "unknown", "interaction": ui or "unknown"}
        if any(field in condition and value not in condition[field] for field, value in values.items()):
            continue
        if "protocol" in condition and protocol.casefold() not in [p.casefold() for p in condition["protocol"]]:
            continue
        matches = []
        for field, text in (("description_matches", description), ("component_matches", component)):
            if field not in condition:
                continue
            matched = next((match for pattern in condition[field] if (match := re.search(pattern, text, re.I))), None)
            if matched is None:
                break
            matches.append(("Description: " if field == "description_matches" else "Component: ") + matched[0])
        else:
            cohort, rule_id = rule["cohort"], rule["id"]
            scenario_evidence = " | ".join(matches)
            break
    return {"cohort_id": cohort, "rule_id": rule_id, "access_vector": av or "unknown", "assignment_source": source,
            "assignment_evidence": evidence, "protocol": protocol, "scenario_evidence": scenario_evidence,
            "privileges": pr or "unknown", "privileges_source": pr_source,
            "interaction": ui or "unknown", "interaction_source": ui_source}


def build_cohort_data(report: dict, findings: list[dict], rules: dict | None = None) -> dict:
    rules = rules if rules is not None else load_rules()
    if report.get("schema_version") != 8:
        raise ValueError("Expected Phase 0 report schema version 8")
    cves = {item["cve"]: item for item in report["cves"]}
    members = []
    vex_count = 0
    for row in findings:
        if row.get("status") == "known_not_affected":
            vex_count += 1
        if row.get("status") not in AFFECTED_STATUSES:
            continue
        if row["cve"] not in cves:
            raise ValueError(f"Finding absent from report: {row['cve']}")
        if row.get("batch_id") != report["batch_id"]:
            raise ValueError("Findings and report belong to different batches")
        source_hash = report["advisory"].get("source_hash")
        if source_hash and row.get("source_hash") != source_hash:
            raise ValueError("Findings and report have different CSAF source hashes")
        member = {key: row.get(key, "") for key in (
            "cve", "product_id", "product_family", "product_name", "product_version",
            "component_name", "third_party_component", "status", "fix_url", "description",
            "cvss_score", "cvss_vector", "cvss_source", "description_candidates")}
        member.update(classify(row, rules))
        members.append(member)
    cohorts = []
    used_cves = {m["cve"] for m in members}
    for cohort_id, definition in rules["cohorts"].items():
        title, question, checks = (definition[key] for key in ("title", "question", "checks"))
        rows = [m for m in members if m["cohort_id"] == cohort_id]
        if not rows:
            continue
        ids = {m["cve"] for m in rows}
        priorities = Counter(cves[cve].get("priority_code") or "Unranked" for cve in ids)
        cohorts.append({"id": cohort_id, "title": title, "question": question, "checks": checks,
                        "candidate": True, "assessment": "unknown", "requires_refinement": definition["requires_refinement"],
                        "cve_count": len(ids), "finding_count": len(rows),
                        "product_count": len({(m["product_family"], m["product_name"]) for m in rows}),
                        "priorities": dict(priorities), "cves": sorted(ids)})
    cohorts.sort(key=lambda c: ("P1" not in c["priorities"], "P2" not in c["priorities"], -c["cve_count"], c["id"]))
    fields = ("cve", "priority_code", "priority_label", "decision_reason", "cvss_score", "epss", "kev", "public_exploits", "vex_state")
    return {"schema_version": 1, "classification_version": CLASSIFICATION_VERSION, "rule_version": rules["rule_version"],
            "rule_catalogue": {"filename": rules["_filename"], "sha256": rules["_sha256"], "schema_version": rules["schema_version"]}, "generated_at": datetime.now(timezone.utc).isoformat(),
            "batch_id": report["batch_id"], "advisory": report["advisory"],
            "observation_date": report.get("observation_date"), "source_statuses": report.get("source_statuses", {}),
            "prioritization_version": report.get("prioritization_version"),
            "summary": {"cohorts": len(cohorts), "affected_cves": len(used_cves), "affected_findings": len(members),
                        "products": len({(m["product_family"], m["product_name"]) for m in members}),
                        "excluded_not_affected_findings": vex_count,
                        "vex_only_cves": len(set(cves) - used_cves),
                        "assignment_sources": dict(Counter(m["assignment_source"] for m in members))},
            "cohorts": cohorts, "members": members,
            "cves": {cve: {key: cves[cve].get(key) for key in fields} for cve in sorted(used_cves)}}


def render_html(data: dict) -> str:
    payload = json.dumps(data, ensure_ascii=True).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    page = HTML.replace("__PDF_STYLE__", PDF_STYLE).replace("__PDF_DIALOG__", PDF_DIALOG).replace("__PDF_SCRIPT__", PDF_SCRIPT).replace("__SCOPE_SCRIPT__", SCOPE_SCRIPT)
    page = page.replace("__GENERATION_TIMESTAMP__", format_report_timestamp(data.get("generated_at")))
    return page.replace("__COHORT_DATA__", payload)


def generate(source: Path, destination: Path, rules_path: Path | None = None) -> dict:
    source, destination = source.resolve(), destination.resolve()
    if destination == source or source in destination.parents:
        raise ValueError("Choose an output directory outside the immutable source bundle")
    report_bytes = (source / "report-data.json").read_bytes()
    findings_bytes = (source / "findings.csv").read_bytes()
    report = json.loads(report_bytes)
    findings = list(csv.DictReader(io.StringIO(findings_bytes.decode("utf-8-sig"))))
    rules = load_rules(rules_path)
    data = build_cohort_data(report, findings, rules)
    data["provenance"] = {"source_bundle": source.name,
                          "report_data_sha256": hashlib.sha256(report_bytes).hexdigest(),
                          "findings_sha256": hashlib.sha256(findings_bytes).hexdigest()}
    catalogue_bytes = (rules_path or Path(__file__).with_name("rules") / "oracle-cohorts.yaml").read_bytes()
    if hashlib.sha256(catalogue_bytes).hexdigest() != rules["_sha256"]:
        raise ValueError("Rule catalogue changed during generation; retry")
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "cohort-rules.yaml").write_bytes(catalogue_bytes)
    (destination / "cohort-data.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (destination / "cohort-view.html").write_text(render_html(data), encoding="utf-8")
    with (destination / "cohort-memberships.csv").open("w", newline="", encoding="utf-8") as handle:
        columns = list(data["members"][0]) if data["members"] else ["cve", "cohort_id"]
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(data["members"])
    return data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Existing Phase 0 bundle directory")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--rules", type=Path, help="Alternative YAML catalogue (default: bundled Oracle rules)")
    args = parser.parse_args(argv)
    try:
        data = generate(args.source, args.output_dir, args.rules)
    except (ValueError, OSError, KeyError) as exc:
        parser.exit(1, f"Error: {exc}\n")
    print(json.dumps(data["summary"], indent=2))
    print(args.output_dir / "cohort-view.html")
    return 0


HTML = asset_text("templates/cohort.html")
