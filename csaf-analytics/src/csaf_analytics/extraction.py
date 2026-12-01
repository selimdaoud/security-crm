"""Product-scoped CSAF finding extraction."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any
from .common import (
    Phase0Error,
    _iso_date,
)
from .constants import (
    STATUS_PRECEDENCE,
)


def _walk_product_branches(
    branches: Iterable[Any],
    products: dict[str, dict[str, str]],
    inherited: Mapping[str, str] | None = None,
) -> None:
    inherited = dict(inherited or {})
    for branch_value in branches:
        if not isinstance(branch_value, dict):
            continue
        branch = branch_value
        context = dict(inherited)
        category = str(branch.get("category") or "").strip()
        name = str(branch.get("name") or "").strip()
        if category and name:
            context[category] = name

        product = branch.get("product")
        if isinstance(product, dict) and product.get("product_id"):
            product_id = str(product["product_id"]).strip()
            helper = product.get("product_identification_helper") or {}
            if not isinstance(helper, dict):
                helper = {}
            products[product_id] = {
                "product_id": product_id,
                "full_name": str(product.get("name") or "").strip(),
                "family": context.get("product_family", ""),
                "name": context.get("product_name")
                or str(product.get("name") or name).strip(),
                "version": context.get("product_version", "")
                or (str(product.get("name") or name).strip()
                    if context.get("product_version_range") else ""),
                "cpe": str(helper.get("cpe") or "").strip(),
            }

        nested = branch.get("branches")
        if isinstance(nested, list):
            _walk_product_branches(nested, products, context)


def _extract_products(document: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    products: dict[str, dict[str, str]] = {}
    tree = document.get("product_tree") or {}
    if not isinstance(tree, dict):
        return products

    branches = tree.get("branches")
    if isinstance(branches, list):
        _walk_product_branches(branches, products)

    full_names = tree.get("full_product_names")
    if isinstance(full_names, list):
        for value in full_names:
            if not isinstance(value, dict) or not value.get("product_id"):
                continue
            product_id = str(value["product_id"]).strip()
            helper = value.get("product_identification_helper") or {}
            if not isinstance(helper, dict):
                helper = {}
            products.setdefault(
                product_id,
                {
                    "product_id": product_id,
                    "family": "",
                    "name": str(value.get("name") or "").strip(),
                    "version": "",
                    "cpe": str(helper.get("cpe") or "").strip(),
                },
            )

    relationships = tree.get("relationships")
    if isinstance(relationships, list):
        for value in relationships:
            if not isinstance(value, dict):
                continue
            full_name = value.get("full_product_name")
            if not isinstance(full_name, dict) or not full_name.get("product_id"):
                continue
            product_id = str(full_name["product_id"]).strip()
            products.setdefault(
                product_id,
                {
                    "product_id": product_id,
                    "family": "",
                    "name": str(full_name.get("name") or "").strip(),
                    "version": "",
                    "cpe": "",
                },
            )
    return products


def _extract_groups(document: Mapping[str, Any]) -> dict[str, set[str]]:
    groups: dict[str, set[str]] = {}
    tree = document.get("product_tree") or {}
    if not isinstance(tree, dict):
        return groups
    for value in tree.get("product_groups") or []:
        if not isinstance(value, dict) or not value.get("group_id"):
            continue
        groups[str(value["group_id"])] = {
            str(item) for item in value.get("product_ids") or [] if item
        }
    return groups


def _target_products(
    value: Mapping[str, Any], groups: Mapping[str, set[str]]
) -> set[str]:
    result = {str(item) for item in value.get("product_ids") or [] if item}
    result.update(str(item) for item in value.get("products") or [] if item)
    for group_id in value.get("group_ids") or []:
        result.update(groups.get(str(group_id), set()))
    return result


def _description(vulnerability: Mapping[str, Any]) -> str:
    notes = vulnerability.get("notes") or []
    preferred = ("description", "summary", "details", "general")
    for category in preferred:
        for note in notes:
            if (
                isinstance(note, dict)
                and str(note.get("category") or "") == category
                and note.get("text")
            ):
                return str(note["text"]).strip()
    return str(vulnerability.get("title") or "").strip()


def _component_values(description: str) -> tuple[str, str]:
    """Extract Oracle's component label and a nested third-party component.

    Oracle descriptions commonly contain ``(component: Security (Log4j))``.
    A small balanced-parenthesis parser is used because a regular expression
    alone would stop at the inner closing parenthesis.
    """
    marker = re.search(r"\(\s*component\s*:\s*", description, re.IGNORECASE)
    if not marker:
        alternate = re.match(
            r"^(?:Vulnerability|Security-in-Depth issue) in (?:the )?(.+?) component of [^.]+\.",
            description, re.IGNORECASE,
        )
        if alternate:
            component = alternate[1].strip()
            nested = re.search(r"\(([^()]*)\)\s*$", component)
            return component, nested[1].strip() if nested else ""
        return "", ""
    depth = 1
    end = len(description)
    for index in range(marker.end(), len(description)):
        character = description[index]
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                end = index
                break
    component = description[marker.end() : end].strip()
    nested = re.search(r"\(([^()]*)\)\s*$", component)
    third_party = nested.group(1).strip() if nested else ""
    return component, third_party


def _product_descriptions(
    vulnerability: Mapping[str, Any],
    product: Mapping[str, str],
) -> list[str]:
    """Resolve Oracle's product-specific notes without borrowing another scope.

    Oracle puts several product descriptions on one CVE. Exact product names
    identify candidates; component context in full product names distinguishes
    multiple affected components of the same product. Several matching notes
    remain separate so their shared evidence and differences are preserved.
    Generic, unscoped descriptions retain the original category precedence.
    """
    def normalized(value: str) -> str:
        return " ".join(value.casefold().split())

    full_name = product.get("full_name", "")
    suffix = full_name.rsplit(" Version ", 1)[0]
    if suffix.startswith(product.get("name", "")):
        suffix = suffix[len(product.get("name", "")):].strip()
    context = suffix[1:-1].split("_", 1)[-1] if suffix.startswith("(") and suffix.endswith(")") else ""
    contexts = {normalized(context), normalized(re.sub(r"\s*\([^()]*\)\s*$", "", context))} - {""}

    for category in ("description", "summary", "details", "general"):
        notes = list(dict.fromkeys(
            str(note["text"]).strip()
            for note in vulnerability.get("notes") or []
            if isinstance(note, dict) and note.get("category") == category
            and note.get("text")
        ))
        if not notes:
            continue
        candidates, generic = [], []
        for text in notes:
            marker = re.search(r"\(\s*component\s*:", text, re.I)
            prefix = text[:marker.start()].strip() if marker else text
            match = re.match(r"^(?:Vulnerability|Security-in-Depth issue) in (?:the )?(.+)", prefix, re.I)
            if not match:
                generic.append(text)
                continue
            name = re.split(r"\s+(?:product|component) of\s+", match[1], maxsplit=1, flags=re.I)[0].strip()
            # Oracle also names several products in one note (e.g. Java SE,
            # JavaFX). Match complete list entries, never arbitrary substrings.
            names = [name, *re.split(r",\s*(?:and\s+)?", name)]
            if " component of " in prefix:
                names += [re.sub(r"\s*\([^()]*\)\s*$", "", value).strip() for value in names]
                family = re.split(r"\s+component of\s+", prefix, maxsplit=1, flags=re.I)[-1].split(". ", 1)[0].rstrip(".")
                if normalized(family) == normalized(product.get("name", "")) and any(
                    context in {normalized(value) for value in names}
                    for context in contexts
                ):
                    names.append(product["name"])
            declared = re.search(r"supported versions that are affected are\s+(.+?)(?:\.\s|$)", text, re.I)
            if declared and product.get("name") and re.search(
                r"(?:^|;)\s*" + re.escape(product["name"]) + r"\s*:", declared[1], re.I
            ):
                names.append(product["name"])
            if normalized(product.get("name", "")) in {normalized(value) for value in names}:
                candidates.append(text)
        if len(candidates) == 1:
            return candidates
        if len(candidates) > 1:
            matched = []
            for text in candidates:
                component, _ = _component_values(text)
                component = re.sub(r"\s*\([^()]*\)\s*$", "", component).strip()
                if normalized(component) in contexts:
                    matched.append(text)
            if len(matched) == 1:
                return matched
            candidates = matched or candidates
            version = product.get("full_name", "").rsplit(" Version ", 1)
            if len(version) == 2:
                version_matches = []
                for text in candidates:
                    declared = re.search(r"(?:supported version that is affected is|supported versions that are affected are)\s+(.+?)(?:\.\s|$)", text, re.I)
                    if declared and version[1].strip() in [value.strip() for value in re.split(r",|\s+and\s+", declared[1])]:
                        version_matches.append(text)
                if len(version_matches) == 1:
                    return version_matches
                return version_matches or candidates
            return candidates
        if len(generic) == 1:
            return generic
        # Do not pick one of several generic notes with conflicting contexts.
        if generic:
            return []
    # A title is safe only when no descriptive notes exist at all.
    if not any(isinstance(note, dict) and note.get("text") for note in vulnerability.get("notes") or []):
        return [str(vulnerability.get("title") or "").strip()] if vulnerability.get("title") else []
    return []


def _product_description(vulnerability: Mapping[str, Any], product: Mapping[str, str]) -> str:
    descriptions = _product_descriptions(vulnerability, product)
    return descriptions[0] if len(descriptions) == 1 else ""


def _description_cvss(description: str) -> dict[str, Any]:
    """Extract an explicitly labelled CVSS score/vector as a fallback."""
    score_match = re.search(
        r"\bCVSS(?:\s+\d(?:\.\d)?)?\s+Base\s+Score\s*[:=]?\s*"
        r"(10(?:\.0+)?|[0-9](?:\.\d+)?)\b",
        description,
        re.IGNORECASE,
    )
    vector_match = re.search(
        r"\b(CVSS:\d(?:\.\d)?/[A-Za-z0-9:/_-]+)", description
    )
    return {
        "baseScore": score_match.group(1) if score_match else "",
        "vectorString": vector_match.group(1) if vector_match else "",
    }


def _status_map(vulnerability: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    status = vulnerability.get("product_status") or {}
    if not isinstance(status, dict):
        return result
    for status_name in reversed(STATUS_PRECEDENCE):
        for product_id in status.get(status_name) or []:
            result[str(product_id)] = status_name
    return result


def _cvss_map(
    vulnerability: Mapping[str, Any], groups: Mapping[str, set[str]]
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for score in vulnerability.get("scores") or []:
        if not isinstance(score, dict):
            continue
        cvss = (
            score.get("cvss_v3_1")
            or score.get("cvss_v3_0")
            or score.get("cvss_v3")
            or score.get("cvss_v2")
            or {}
        )
        if not isinstance(cvss, dict):
            continue
        for product_id in _target_products(score, groups):
            result[product_id] = cvss
    return result


def _flag_map(
    vulnerability: Mapping[str, Any], groups: Mapping[str, set[str]]
) -> dict[str, str]:
    result: dict[str, str] = {}
    for flag in vulnerability.get("flags") or []:
        if not isinstance(flag, dict):
            continue
        label = str(flag.get("label") or "").strip()
        for product_id in _target_products(flag, groups):
            result[product_id] = label
    return result


def _remediation_map(
    vulnerability: Mapping[str, Any], groups: Mapping[str, set[str]]
) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for remediation in vulnerability.get("remediations") or []:
        if not isinstance(remediation, dict):
            continue
        details = str(remediation.get("details") or "")
        note_match = re.search(
            r"(?:Doc(?:ument)?\s*ID|MOS\s*(?:note)?)\s*[:#-]?\s*"
            r"(\d{5,}(?:\.\d+)?)",
            details,
            flags=re.IGNORECASE,
        )
        value = {
            "url": str(remediation.get("url") or "").strip(),
            "note": note_match.group(1) if note_match else "",
            "category": str(remediation.get("category") or "").strip(),
        }
        targets = _target_products(remediation, groups)
        if not targets:
            continue
        for product_id in targets:
            result.setdefault(product_id, value)
    return result


def _vector_parts(vector: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in vector.split("/"):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        if key in {"AV", "PR", "UI", "S", "C", "I", "A"}:
            result[key] = value
    return result


def _tracking_metadata(
    document: Mapping[str, Any], source_hash: str, filename: str, source_url: str
) -> dict[str, str]:
    metadata = document.get("document") or {}
    if not isinstance(metadata, dict):
        raise Phase0Error("CSAF document is missing the required 'document' object")
    tracking = metadata.get("tracking") or {}
    publisher = metadata.get("publisher") or {}
    distribution = metadata.get("distribution") or {}
    tlp = distribution.get("tlp") or {} if isinstance(distribution, dict) else {}
    if not isinstance(tracking, dict):
        tracking = {}
    reference = str(tracking.get("id") or "").strip()
    revision = str(tracking.get("version") or "").strip()
    if not reference or not revision:
        raise Phase0Error("CSAF document requires document.tracking.id and version")
    references = metadata.get("references") or []
    advisory_url = ""
    if isinstance(references, list):
        candidates = [
            value
            for value in references
            if isinstance(value, dict)
            and str(value.get("url") or "").strip()
            and str(value.get("category") or "").casefold() != "self"
        ]
        if candidates:
            preferred = next(
                (
                    value
                    for value in candidates
                    if "advisory" in str(value.get("summary") or "").casefold()
                    or "html" in str(value.get("summary") or "").casefold()
                ),
                candidates[0],
            )
            advisory_url = str(preferred.get("url") or "").strip()
    return {
        "vendor": str(publisher.get("name") or "Unknown").strip()
        if isinstance(publisher, dict)
        else "Unknown",
        "advisory_reference": reference,
        "advisory_revision": revision,
        "advisory_title": str(metadata.get("title") or "").strip(),
        "advisory_url": advisory_url,
        "source_hash": source_hash,
        "source_filename": filename,
        "source_url": source_url,
        "published_date": _iso_date(tracking.get("initial_release_date")),
        "revised_date": _iso_date(tracking.get("current_release_date")),
        "tlp": str(tlp.get("label") or "").strip()
        if isinstance(tlp, dict)
        else "",
    }


def extract_findings(
    document: Mapping[str, Any],
    batch_id: str,
    source_hash: str,
    filename: str,
    source_url: str,
) -> list[dict[str, Any]]:
    metadata = _tracking_metadata(document, source_hash, filename, source_url)
    products = _extract_products(document)
    groups = _extract_groups(document)
    rows: list[dict[str, Any]] = []

    vulnerabilities = document.get("vulnerabilities") or []
    if not isinstance(vulnerabilities, list):
        raise Phase0Error("CSAF vulnerabilities must be an array")
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue
        cve = str(vulnerability.get("cve") or vulnerability.get("id") or "").strip()
        if not cve:
            continue
        statuses = _status_map(vulnerability)
        scores = _cvss_map(vulnerability, groups)
        flags = _flag_map(vulnerability, groups)
        remediations = _remediation_map(vulnerability, groups)
        for product_id, status in sorted(statuses.items()):
            product = products.get(
                product_id,
                {
                    "product_id": product_id,
                    "family": "",
                    "name": product_id,
                    "version": "",
                    "cpe": "",
                },
            )
            descriptions = _product_descriptions(vulnerability, product)
            description = "\n\n".join(descriptions)
            components = [_component_values(text) for text in descriptions]
            component_name = "; ".join(dict.fromkeys(value[0] for value in components if value[0]))
            third_party_component = "; ".join(dict.fromkeys(value[1] for value in components if value[1]))
            # Multiple component descriptions can carry different scores. Only
            # an unambiguous description may supply a fallback CVSS value.
            description_score = _description_cvss(descriptions[0]) if len(descriptions) == 1 else {}
            score = scores.get(product_id, {})
            cvss_source = "csaf_scores" if score else ""
            if not score and status != "known_not_affected" and any(
                description_score.values()
            ):
                score = description_score
                cvss_source = "description_fallback"
            vector = str(
                score.get("vectorString") or score.get("vector_string") or ""
            ).strip()
            parts = _vector_parts(vector)
            remediation = remediations.get(product_id, {})
            row: dict[str, Any] = {
                **metadata,
                "batch_id": batch_id,
                "cve": cve.upper(),
                "description": description,
                "description_candidates": json.dumps(descriptions, ensure_ascii=False) if len(descriptions) > 1 else "",
                "component_name": component_name,
                "third_party_component": third_party_component,
                "product_id": product_id,
                "product_family": product["family"],
                "product_name": product["name"],
                "product_version": product["version"],
                "cpe": product["cpe"],
                "status": status,
                "vex_justification": flags.get(product_id, ""),
                "cvss_score": score.get("baseScore")
                if score.get("baseScore") is not None
                else score.get("base_score", ""),
                "cvss_vector": vector,
                "cvss_source": cvss_source,
                "av": parts.get("AV", ""),
                "pr": parts.get("PR", ""),
                "ui": parts.get("UI", ""),
                "scope_value": parts.get("S", ""),
                "confidentiality": parts.get("C", ""),
                "integrity": parts.get("I", ""),
                "availability": parts.get("A", ""),
                "pre_auth": int(
                    parts.get("AV") == "N"
                    and parts.get("PR") == "N"
                    and parts.get("UI") == "N"
                ),
                "scope_changed": int(parts.get("S") == "C"),
                "high_impact": int(
                    parts.get("C") == "H" or parts.get("I") == "H"
                ),
                "fix_url": remediation.get("url", ""),
                "fix_note": remediation.get("note", ""),
                "fix_category": remediation.get("category", ""),
                "vendor_bug_id": "",
            }
            rows.append(row)
    return rows
