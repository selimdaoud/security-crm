"""Deterministic priority policy and advisory read model."""

from __future__ import annotations

import re
from collections.abc import Mapping
from collections import Counter
from typing import Any
from .constants import (
    AFFECTED_STATUSES,
    HIGH_EPSS_PERCENTILE,
    P1_EPSS_THRESHOLD,
    PRIORITIZATION_VERSION,
    REPORT_SCHEMA_VERSION,
)
from .common import (
    Phase0Error,
)


def _number_or_none(value: Any) -> float | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _integer_or_none(value: Any) -> int | None:
    number = _number_or_none(value)
    return int(number) if number is not None else None


def _critical_network_exposure(finding: Mapping[str, Any]) -> bool:
    """Require the score and all qualifying CVSS metrics on the same finding."""
    score = _number_or_none(finding.get("cvss_score"))
    vector = str(finding.get("cvss_vector") or "")
    if score is None or not 9 <= score <= 10 or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return False
    pairs = [part.split(":", 1) for part in vector.split("/")[1:] if ":" in part]
    required = {"AV": "N", "AC": "L", "PR": "N", "UI": "N"}
    return all([value for key, value in pairs if key == metric] == [expected]
               for metric, expected in required.items())


def _decision_tier(cve: Mapping[str, Any]) -> tuple[int, str]:
    if cve.get("kev") is True:
        return 1, "KEV: confirmed exploitation"
    probability = _number_or_none(cve.get("epss"))
    if probability is not None and probability >= P1_EPSS_THRESHOLD:
        return 1, f"Very high EPSS: {probability:.1%} probability (≥70%)"
    if (cve.get("public_exploits") or 0) > 0 and cve.get("pre_auth"):
        return 3, "NVD Exploit reference and pre-auth"
    if (cve.get("epss_percentile") or 0) >= HIGH_EPSS_PERCENTILE:
        percentile = round(float(cve["epss_percentile"]) * 100)
        suffix = "th" if 10 <= percentile % 100 <= 20 else {
            1: "st",
            2: "nd",
            3: "rd",
        }.get(percentile % 10, "th")
        probability_text = (
            f"{probability:.1%} probability, " if probability is not None else ""
        )
        return (
            4,
            f"High EPSS: {probability_text}{percentile}{suffix} percentile",
        )
    if (cve.get("public_exploits") or 0) > 0:
        return 5, "NVD Exploit-tagged reference"
    if cve.get("critical_network_exposure", _critical_network_exposure(cve)):
        return 6, "Critical network exposure: low-complexity exploitation without authentication or user interaction"
    if cve.get("pre_auth") and (cve.get("cvss_score") or 0) >= 9:
        return 7, "Critical pre-auth"
    if cve.get("pre_auth"):
        return 8, "Pre-auth"
    if cve.get("scope_changed"):
        return 9, "Scope changed"
    return 10, "Standard advisory cycle"


def _business_priority(tier: int) -> tuple[str, str]:
    if tier == 1:
        return "P1", "Immediate Exploitation Priority"
    if tier <= 6:
        return "P2", "High Remediation Priority"
    if tier <= 9:
        return "P3", "Elevated Technical Exposure"
    return "P4", "Standard Advisory"


def build_report_data(
    findings: list[dict[str, Any]],
    enrichment: list[dict[str, Any]],
    source_statuses: Mapping[str, Mapping[str, str]],
    execution_started_at: str,
) -> dict[str, Any]:
    """Build the versioned, CVE-level read model consumed by the HTML report."""
    if not findings:
        raise Phase0Error("Cannot build report data without findings")
    first = findings[0]
    enrich_by_cve = {str(row["cve"]): row for row in enrichment}
    affected = [
        row for row in findings if str(row.get("status")) in AFFECTED_STATUSES
    ]
    vex = [row for row in findings if row.get("status") == "known_not_affected"]

    by_cve: dict[str, list[dict[str, Any]]] = {}
    for row in affected:
        by_cve.setdefault(str(row["cve"]), []).append(row)
    vex_by_cve: dict[str, list[dict[str, Any]]] = {}
    for row in vex:
        vex_by_cve.setdefault(str(row["cve"]), []).append(row)

    def enrichment_values(cve: str) -> dict[str, Any]:
        enrichment_row = enrich_by_cve.get(cve, {})
        epss_status = str(enrichment_row.get("epss_status") or "unavailable")
        kev_status = str(enrichment_row.get("kev_status") or "unavailable")
        exploit_status = str(
            enrichment_row.get("exploit_status") or "unavailable"
        )
        return {
            "epss": _number_or_none(enrichment_row.get("epss"))
            if epss_status == "success"
            else None,
            "epss_percentile": _number_or_none(
                enrichment_row.get("epss_percentile")
            )
            if epss_status == "success"
            else None,
            "kev": bool(_integer_or_none(enrichment_row.get("kev")))
            if kev_status == "success"
            else None,
            "kev_added": str(enrichment_row.get("kev_added") or ""),
            "kev_due": str(enrichment_row.get("kev_due") or ""),
            "kev_ransomware": str(
                enrichment_row.get("kev_ransomware") or ""
            ),
            "public_exploits": _integer_or_none(
                enrichment_row.get("public_exploits")
            )
            if exploit_status == "success"
            else None,
            "exploit_url": str(enrichment_row.get("exploit_url") or ""),
            "source_statuses": {
                "epss": epss_status,
                "kev": kev_status,
                "public_exploits": exploit_status,
            },
        }

    def remediation_values(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        grouped: dict[tuple[str, str, str], dict[str, set[str]]] = {}
        for row in rows:
            url = str(row.get("fix_url") or "").strip()
            if not url:
                continue
            key = (
                url,
                str(row.get("fix_category") or "").strip(),
                str(row.get("fix_note") or "").strip(),
            )
            bucket = grouped.setdefault(
                key, {"product_ids": set(), "families": set()}
            )
            bucket["product_ids"].add(str(row.get("product_id") or ""))
            family = str(row.get("product_family") or "").strip()
            if family:
                bucket["families"].add(family)
        return [
            {
                "url": key[0],
                "category": key[1],
                "note": key[2],
                "product_count": len(values["product_ids"]),
                "families": sorted(values["families"]),
            }
            for key, values in sorted(
                grouped.items(), key=lambda item: (item[0][0], item[0][1], item[0][2])
            )
        ]

    cve_rows: list[dict[str, Any]] = []
    for cve, rows in sorted(by_cve.items()):
        vex_rows = vex_by_cve.get(cve, [])
        scored = [
            (score, row)
            for row in rows
            if (score := _number_or_none(row.get("cvss_score"))) is not None
        ]
        max_score, score_row = max(scored, key=lambda item: item[0]) if scored else (None, {})
        components = Counter(
            str(row.get("third_party_component") or "").strip()
            for row in rows
            if str(row.get("third_party_component") or "").strip()
        )
        component = (
            sorted(components.items(), key=lambda item: (-item[1], item[0]))[0][0]
            if components
            else ""
        )
        affected_product_count = len({str(row["product_id"]) for row in rows})
        vex_product_count = len({str(row["product_id"]) for row in vex_rows})
        cve_row: dict[str, Any] = {
            "cve": cve,
            "description": str(rows[0].get("description") or ""),
            "product_count": affected_product_count,
            "affected_product_count": affected_product_count,
            "vex_product_count": vex_product_count,
            "vex_state": "partial" if vex_rows else "none",
            "vex_justifications": sorted(
                {
                    str(row.get("vex_justification") or "Not specified")
                    for row in vex_rows
                }
            ),
            "remediations": remediation_values(rows),
            "families": sorted(
                {
                    str(row.get("product_family") or "").strip()
                    for row in rows
                    if str(row.get("product_family") or "").strip()
                }
            ),
            "third_party_component": component,
            "cvss_score": max_score,
            "cvss_vector": str(score_row.get("cvss_vector") or ""),
            "cvss_source": str(score_row.get("cvss_source") or ""),
            "critical_network_exposure": any(_critical_network_exposure(row) for row in rows),
            "pre_auth": any(str(row.get("pre_auth")) == "1" for row in rows),
            "scope_changed": any(
                str(row.get("scope_changed")) == "1" for row in rows
            ),
            "high_impact": any(
                str(row.get("high_impact")) == "1" for row in rows
            ),
            **enrichment_values(cve),
        }
        tier, reason = _decision_tier(cve_row)
        priority_code, priority_label = _business_priority(tier)
        cve_row["tier"] = tier
        cve_row["priority_code"] = priority_code
        cve_row["priority_label"] = priority_label
        cve_row["decision_reason"] = reason
        cve_rows.append(cve_row)

    for cve in sorted(set(vex_by_cve) - set(by_cve)):
        rows = vex_by_cve[cve]
        vex_product_count = len({str(row["product_id"]) for row in rows})
        cve_rows.append(
            {
                "cve": cve,
                "description": str(rows[0].get("description") or ""),
                "product_count": 0,
                "affected_product_count": 0,
                "vex_product_count": vex_product_count,
                "vex_state": "complete",
                "vex_justifications": sorted(
                    {
                        str(row.get("vex_justification") or "Not specified")
                        for row in rows
                    }
                ),
                "remediations": [],
                "families": sorted(
                    {
                        str(row.get("product_family") or "").strip()
                        for row in rows
                        if str(row.get("product_family") or "").strip()
                    }
                ),
                "third_party_component": "",
                "cvss_score": None,
                "cvss_vector": "",
                "cvss_source": "",
                "pre_auth": False,
                "scope_changed": False,
                "high_impact": False,
                "tier": None,
                "priority_code": None,
                "priority_label": None,
                "decision_reason": "Fully closed by VEX",
                **enrichment_values(cve),
            }
        )

    active_cve_rows = [row for row in cve_rows if row["vex_state"] != "complete"]

    findings_by_product: dict[str, list[dict[str, Any]]] = {}
    for row in findings:
        findings_by_product.setdefault(str(row["product_id"]), []).append(row)
    product_rows: list[dict[str, Any]] = []
    for product_id, rows in sorted(findings_by_product.items()):
        affected_rows = [
            row for row in rows if str(row.get("status")) in AFFECTED_STATUSES
        ]
        vex_rows = [row for row in rows if row.get("status") == "known_not_affected"]
        base = affected_rows[0] if affected_rows else rows[0]
        cve_details: list[dict[str, Any]] = []
        for row in affected_rows:
            cve = str(row["cve"])
            signals = enrichment_values(cve)
            decision_input = {
                "kev": signals["kev"],
                "public_exploits": signals["public_exploits"],
                "epss": signals["epss"],
                "epss_percentile": signals["epss_percentile"],
                "pre_auth": str(row.get("pre_auth")) == "1",
                "cvss_score": _number_or_none(row.get("cvss_score")),
                "cvss_vector": str(row.get("cvss_vector") or ""),
                "critical_network_exposure": _critical_network_exposure(row),
                "scope_changed": str(row.get("scope_changed")) == "1",
            }
            tier, reason = _decision_tier(decision_input)
            priority_code, priority_label = _business_priority(tier)
            cve_details.append(
                {
                    "cve": cve,
                    "tier": tier,
                    "priority_code": priority_code,
                    "priority_label": priority_label,
                    "reason": reason,
                    "pre_auth": decision_input["pre_auth"],
                    "scope_changed": decision_input["scope_changed"],
                    "cvss_score": decision_input["cvss_score"],
                    "epss": signals["epss"],
                    "epss_percentile": signals["epss_percentile"],
                    "kev": signals["kev"],
                    "public_exploits": signals["public_exploits"],
                }
            )
        cve_details.sort(
            key=lambda item: (
                item["tier"],
                -(item["epss"] if item["epss"] is not None else -1),
                -(item["cvss_score"] if item["cvss_score"] is not None else -1),
                item["cve"],
            )
        )
        priority = cve_details[0] if cve_details else None
        raw_version = str(base.get("product_version") or "")
        version_match = re.search(r"\bVersion\s+(.+)$", raw_version)
        version_label = (
            version_match.group(1).strip()
            if version_match
            else raw_version or product_id.rsplit("V-", 1)[-1]
        )
        product_name = str(base.get("product_name") or product_id)
        context_match = re.search(r"\(([^()]*)\)\s+Version\b", raw_version)
        product_context = context_match.group(1).strip() if context_match else ""
        if product_context.startswith(product_name):
            product_context = product_context[len(product_name) :].lstrip(" _-")
        version_vex_cves = sorted({str(row["cve"]) for row in vex_rows})
        product_rows.append(
            {
                "product_id": product_id,
                "product_family": str(base.get("product_family") or ""),
                "product_name": product_name,
                "product_version": raw_version,
                "version_label": version_label,
                "product_context": product_context,
                "cpe": str(base.get("cpe") or ""),
                "state": "active" if affected_rows else "complete_vex",
                "tier": priority["tier"] if priority else None,
                "priority_code": priority["priority_code"] if priority else None,
                "priority_label": priority["priority_label"] if priority else None,
                "decision_reason": (
                    f"{priority['reason']} ({priority['cve']})"
                    if priority
                    else "All CVEs are closed by VEX"
                ),
                "affected_cve_count": len(cve_details),
                "affected_cves": [item["cve"] for item in cve_details],
                "pre_auth_cves": [
                    item["cve"] for item in cve_details if item["pre_auth"]
                ],
                "scope_changed_cves": [
                    item["cve"] for item in cve_details if item["scope_changed"]
                ],
                "kev_cves": [
                    item["cve"] for item in cve_details if item["kev"] is True
                ],
                "public_exploit_cves": [
                    item["cve"]
                    for item in cve_details
                    if (item["public_exploits"] or 0) > 0
                ],
                "pre_auth_cve_count": sum(item["pre_auth"] for item in cve_details),
                "scope_changed_cve_count": sum(
                    item["scope_changed"] for item in cve_details
                ),
                "kev_cve_count": sum(item["kev"] is True for item in cve_details)
                if source_statuses.get("kev", {}).get("status") == "success"
                else None,
                "public_exploit_cve_count": sum(
                    (item["public_exploits"] or 0) > 0 for item in cve_details
                )
                if source_statuses.get("public_exploits", {}).get("status")
                == "success"
                else None,
                "max_epss": max(
                    (item["epss"] for item in cve_details if item["epss"] is not None),
                    default=None,
                ),
                "max_cvss": max(
                    (
                        item["cvss_score"]
                        for item in cve_details
                        if item["cvss_score"] is not None
                    ),
                    default=None,
                ),
                "vex_cve_count": len(version_vex_cves),
                "vex_cves": version_vex_cves,
                "vex_only_cve_count": len(version_vex_cves),
                "vex_only_cves": version_vex_cves,
                "mixed_status_cve_count": 0,
                "mixed_status_cves": [],
                "vex_justifications": sorted(
                    {
                        str(row.get("vex_justification") or "Not specified")
                        for row in vex_rows
                    }
                ),
                "remediations": remediation_values(affected_rows),
            }
        )
    product_rows.sort(
        key=lambda row: (
            int(row["tier"]) if row["tier"] is not None else 99,
            -(row["max_epss"] if row["max_epss"] is not None else -1),
            -(row["max_cvss"] if row["max_cvss"] is not None else -1),
            row["product_family"],
            row["product_name"],
            row["product_version"],
        )
    )

    grouped_versions: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in product_rows:
        key = (row["product_family"], row["product_name"])
        grouped_versions.setdefault(key, []).append(row)
    product_groups: list[dict[str, Any]] = []
    for (family, name), versions in grouped_versions.items():
        active_versions = [row for row in versions if row["state"] == "active"]
        priority_version = min(
            active_versions,
            key=lambda row: (
                int(row["tier"]),
                -(row["max_epss"] if row["max_epss"] is not None else -1),
                -(row["max_cvss"] if row["max_cvss"] is not None else -1),
                row["version_label"],
            ),
            default=None,
        )
        remediation_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
        for version in active_versions:
            for item in version["remediations"]:
                key = (item["url"], item["category"], item["note"])
                bucket = remediation_groups.setdefault(
                    key, {"product_ids": set(), "families": set()}
                )
                bucket["product_ids"].add(version["product_id"])
                bucket["families"].update(item["families"])
        remediations = [
            {
                "url": key[0],
                "category": key[1],
                "note": key[2],
                "product_count": len(values["product_ids"]),
                "families": sorted(values["families"]),
            }
            for key, values in sorted(remediation_groups.items())
        ]
        affected_cve_set = {
            cve for version in active_versions for cve in version["affected_cves"]
        }
        affected_cves = sorted(affected_cve_set)
        pre_auth_cves = sorted(
            {cve for version in active_versions for cve in version["pre_auth_cves"]}
        )
        scope_changed_cves = sorted(
            {
                cve
                for version in active_versions
                for cve in version["scope_changed_cves"]
            }
        )
        kev_cves = sorted(
            {cve for version in active_versions for cve in version["kev_cves"]}
        )
        public_exploit_cves = sorted(
            {
                cve
                for version in active_versions
                for cve in version["public_exploit_cves"]
            }
        )
        vex_cve_set = {cve for version in versions for cve in version["vex_cves"]}
        vex_cves = sorted(vex_cve_set)
        vex_only_cves = sorted(vex_cve_set - affected_cve_set)
        mixed_status_cves = sorted(vex_cve_set & affected_cve_set)
        product_groups.append(
            {
                "product_family": family,
                "product_name": name,
                "state": "active" if active_versions else "complete_vex",
                "tier": priority_version["tier"] if priority_version else None,
                "priority_code": (
                    priority_version["priority_code"] if priority_version else None
                ),
                "priority_label": (
                    priority_version["priority_label"] if priority_version else None
                ),
                "decision_reason": (
                    priority_version["decision_reason"]
                    if priority_version
                    else "All versions are closed by VEX"
                ),
                "version_count": len(versions),
                "affected_version_count": len(active_versions),
                "complete_vex_version_count": len(versions) - len(active_versions),
                "affected_cve_count": len(affected_cves),
                "affected_cves": affected_cves,
                "pre_auth_cve_count": len(pre_auth_cves),
                "pre_auth_cves": pre_auth_cves,
                "scope_changed_cve_count": len(scope_changed_cves),
                "scope_changed_cves": scope_changed_cves,
                "kev_cve_count": len(kev_cves)
                if source_statuses.get("kev", {}).get("status") == "success"
                else None,
                "kev_cves": kev_cves,
                "public_exploit_cve_count": len(public_exploit_cves)
                if source_statuses.get("public_exploits", {}).get("status")
                == "success"
                else None,
                "public_exploit_cves": public_exploit_cves,
                "max_epss": max(
                    (
                        version["max_epss"]
                        for version in active_versions
                        if version["max_epss"] is not None
                    ),
                    default=None,
                ),
                "max_cvss": max(
                    (
                        version["max_cvss"]
                        for version in active_versions
                        if version["max_cvss"] is not None
                    ),
                    default=None,
                ),
                "vex_cve_count": len(vex_cves),
                "vex_cves": vex_cves,
                "vex_only_cve_count": len(vex_only_cves),
                "vex_only_cves": vex_only_cves,
                "mixed_status_cve_count": len(mixed_status_cves),
                "mixed_status_cves": mixed_status_cves,
                "vex_justifications": sorted(
                    {
                        justification
                        for version in versions
                        for justification in version["vex_justifications"]
                    }
                ),
                "remediations": remediations,
                "versions": sorted(
                    versions,
                    key=lambda row: (
                        int(row["tier"]) if row["tier"] is not None else 99,
                        row["version_label"],
                        row["product_id"],
                    ),
                ),
            }
        )
    product_groups.sort(
        key=lambda row: (
            int(row["tier"]) if row["tier"] is not None else 99,
            -(row["max_epss"] if row["max_epss"] is not None else -1),
            -(row["max_cvss"] if row["max_cvss"] is not None else -1),
            row["product_family"],
            row["product_name"],
        )
    )

    family_counts: Counter[str] = Counter()
    family_pre_auth: Counter[str] = Counter()
    component_counts: Counter[str] = Counter()
    age_counts: Counter[str] = Counter()
    for row in affected:
        family = str(row.get("product_family") or "").strip() or "Unclassified"
        family_counts[family] += 1
        if str(row.get("pre_auth")) == "1":
            family_pre_auth[family] += 1
        component = str(row.get("third_party_component") or "").strip()
        if component:
            component_counts[component] += 1
        match = re.match(r"^CVE-(\d{4})-", str(row.get("cve") or ""))
        if match:
            age_counts[match.group(1)] += 1

    vex_counts = Counter(
        str(row.get("vex_justification") or "Not specified") for row in vex
    )
    epss_success = source_statuses.get("epss", {}).get("status") == "success"
    kev_success = source_statuses.get("kev", {}).get("status") == "success"
    exploit_success = (
        source_statuses.get("public_exploits", {}).get("status") == "success"
    )
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "prioritization_version": PRIORITIZATION_VERSION,
        "batch_id": str(first.get("batch_id") or ""),
        "execution_started_at": execution_started_at,
        "advisory": {
            "vendor": str(first.get("vendor") or ""),
            "reference": str(first.get("advisory_reference") or ""),
            "revision": str(first.get("advisory_revision") or ""),
            "title": str(first.get("advisory_title") or ""),
            "url": str(first.get("advisory_url") or ""),
            "published_date": str(first.get("published_date") or ""),
            "revised_date": str(first.get("revised_date") or ""),
            "tlp": str(first.get("tlp") or ""),
            "source_hash": str(first.get("source_hash") or ""),
        },
        "observation_date": str(enrichment[0].get("observed_date") or "")
        if enrichment
        else "",
        "source_statuses": dict(source_statuses),
        "kpis": {
            "priority_1_cves": sum(
                row["priority_code"] == "P1" for row in active_cve_rows
            )
            if kev_success
            else None,
            "affected_cves": len(active_cve_rows),
            "affected_findings": len(affected),
            "pre_auth_cves": sum(row["pre_auth"] for row in active_cve_rows),
            "kev_cves": sum(row["kev"] is True for row in active_cve_rows)
            if kev_success
            else None,
            "public_exploit_cves": sum(
                (row["public_exploits"] or 0) > 0 for row in active_cve_rows
            )
            if exploit_success
            else None,
            "scope_changed_cves": sum(
                row["scope_changed"] for row in active_cve_rows
            ),
            "vex_findings": len(vex),
            "vex_cves": len(vex_by_cve),
            "complete_vex_cves": sum(
                row["vex_state"] == "complete" for row in cve_rows
            ),
            "affected_products": sum(
                row["state"] == "active" for row in product_groups
            ),
            "complete_vex_products": sum(
                row["state"] == "complete_vex" for row in product_groups
            ),
            "affected_product_versions": sum(
                row["state"] == "active" for row in product_rows
            ),
            "complete_vex_product_versions": sum(
                row["state"] == "complete_vex" for row in product_rows
            ),
        },
        "cves": sorted(
            cve_rows,
            key=lambda row: (
                int(row["tier"]) if row["tier"] is not None else 99,
                -(row["epss"] if row["epss"] is not None else -1),
                -(row["cvss_score"] if row["cvss_score"] is not None else -1),
                row["cve"],
            ),
        ),
        "products": product_groups,
        "aggregates": {
            "product_families": [
                {
                    "name": name,
                    "affected_findings": count,
                    "pre_auth_findings": family_pre_auth[name],
                }
                for name, count in sorted(
                    family_counts.items(), key=lambda item: (-item[1], item[0])
                )
            ],
            "third_party_components": [
                {"name": name, "affected_findings": count}
                for name, count in sorted(
                    component_counts.items(), key=lambda item: (-item[1], item[0])
                )
            ],
            "cve_age": [
                {"year": year, "affected_findings": age_counts[year]}
                for year in sorted(age_counts)
            ],
            "vex_justifications": [
                {"name": name, "findings": count}
                for name, count in sorted(
                    vex_counts.items(), key=lambda item: (-item[1], item[0])
                )
            ],
        },
        "data_quality": {
            "affected_findings_without_cvss": sum(
                not str(row.get("cvss_score") or "").strip() for row in affected
            ),
            "affected_cves_without_epss": sum(
                row["epss"] is None for row in active_cve_rows
            )
            if epss_success
            else None,
            "affected_findings_without_component": sum(
                not str(row.get("component_name") or "").strip() for row in affected
            ),
        },
    }
    return report
