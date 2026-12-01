"""Load and validate the declarative Oracle cohort catalogue."""

from __future__ import annotations

import re
from pathlib import Path
from hashlib import sha256


DEFAULT_RULES_PATH = Path(__file__).with_name("rules") / "oracle-cohorts.yaml"
LEGACY_RULES_PATH = Path(__file__).with_name("rules") / "oracle-cohorts-protocol-v1.yaml"


def _keys(value, required, optional=(), *, where):
    if not isinstance(value, dict):
        raise ValueError(f"{where}: expected a mapping")
    missing = set(required) - value.keys()
    extra = value.keys() - set(required) - set(optional)
    if missing or extra:
        raise ValueError(f"{where}: missing keys {sorted(missing)}, unknown keys {sorted(extra)}")


def _text(value, where):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}: expected a non-empty string")


def _strings(value, where):
    if not isinstance(value, list) or not value:
        raise ValueError(f"{where}: expected a non-empty list")
    for item in value:
        _text(item, where)


def validate_rules(data: dict) -> None:
    _keys(data, {"schema_version", "rule_version", "cohorts", "extraction", "rules", "fallback_cohort"}, where="catalogue")
    if type(data["schema_version"]) is not int or data["schema_version"] not in (1, 2):
        raise ValueError("Unsupported cohort rule schema_version; expected 1 or 2")
    if type(data["rule_version"]) is not int or data["rule_version"] < 1:
        raise ValueError("rule_version must be a positive integer")
    cohorts = data["cohorts"]
    if not isinstance(cohorts, dict) or not cohorts:
        raise ValueError("cohorts must be a non-empty mapping")
    for cohort_id, cohort in cohorts.items():
        if not isinstance(cohort_id, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*", cohort_id):
            raise ValueError(f"Invalid cohort ID: {cohort_id!r}")
        _keys(cohort, {"title", "question", "checks", "requires_refinement"}, where=cohort_id)
        for field in ("title", "question"):
            _text(cohort[field], f"{cohort_id}.{field}")
        _strings(cohort["checks"], f"{cohort_id}.checks")
        if type(cohort["requires_refinement"]) is not bool:
            raise ValueError(f"{cohort_id}.requires_refinement must be a boolean")
    if not isinstance(data["fallback_cohort"], str) or data["fallback_cohort"] not in cohorts:
        raise ValueError("fallback_cohort must reference a defined cohort")
    extraction = data["extraction"]
    metrics = {"access_vector": {"N", "A", "L", "P"}, "privileges": {"N", "L", "H"}, "interaction": {"N", "R"}}
    _keys(extraction, {"protocol_pattern", *metrics}, where="extraction")
    _text(extraction["protocol_pattern"], "extraction.protocol_pattern")
    try:
        if re.compile(extraction["protocol_pattern"]).groups != 1:
            raise ValueError("protocol_pattern requires exactly one capture group")
    except re.error as exc:
        raise ValueError(f"Invalid protocol_pattern: {exc}") from exc
    ids = {"fallback"}
    for field, allowed in metrics.items():
        entries = extraction[field]
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"extraction.{field}: expected a non-empty list")
        for entry in entries:
            _keys(entry, {"id", "pattern", "value"}, where=f"extraction.{field}")
            _rule_id(entry["id"], ids)
            if not isinstance(entry["value"], str) or entry["value"] not in allowed:
                raise ValueError(f"Invalid {field} value: {entry['value']!r}")
            _text(entry["pattern"], f"{entry['id']}.pattern")
            try:
                compiled = re.compile(entry["pattern"], re.I)
            except re.error as exc:
                raise ValueError(f"Invalid regex in {entry['id']}: {exc}") from exc
            if compiled.search(""):
                raise ValueError(f"{entry['id']}: pattern must not match empty input")
    if not isinstance(data["rules"], list) or not data["rules"]:
        raise ValueError("rules must be a non-empty list")
    for rule in data["rules"]:
        _keys(rule, {"id", "when", "cohort"}, where="rule")
        _rule_id(rule["id"], ids)
        optional = {"protocol"}
        if data["schema_version"] == 2:
            optional.update({"privileges", "interaction", "description_matches", "component_matches"})
        _keys(rule["when"], {"access_vector"}, optional, where=rule["id"])
        for field, values in rule["when"].items():
            _strings(values, f"{rule['id']}.{field}")
        if not set(rule["when"]["access_vector"]) <= metrics["access_vector"]:
            raise ValueError(f"{rule['id']}: unsupported access vector")
        for field in ("privileges", "interaction"):
            if field in rule["when"] and not set(rule["when"][field]) <= metrics[field] | {"unknown"}:
                raise ValueError(f"{rule['id']}: unsupported {field}")
        for field in ("description_matches", "component_matches"):
            for pattern in rule["when"].get(field, []):
                try:
                    compiled = re.compile(pattern, re.I)
                except re.error as exc:
                    raise ValueError(f"Invalid regex in {rule['id']}.{field}: {exc}") from exc
                if compiled.search(""):
                    raise ValueError(f"{rule['id']}.{field}: pattern must not match empty input")
        if not isinstance(rule["cohort"], str) or rule["cohort"] not in cohorts:
            raise ValueError(f"{rule['id']}: unknown cohort reference")


def _rule_id(value, ids):
    _text(value, "rule id")
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", value) or value in ids:
        raise ValueError(f"Invalid or duplicate rule ID: {value}")
    ids.add(value)


def load_rules(path: Path | None = None) -> dict:
    try:
        import yaml
    except ImportError as exc:
        raise ValueError('YAML support requires PyYAML: install the project with pip install "./csaf-analytics[cohorts]"') from exc

    # SafeLoader rejects executable tags; additionally reject duplicate keys.
    class UniqueKeyLoader(yaml.SafeLoader):
        pass

    def mapping(loader, node):
        result = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise ValueError("YAML mapping keys must be strings")
            if key in result:
                raise ValueError(f"Duplicate YAML key: {key}")
            result[key] = loader.construct_object(value_node, deep=True)
        return result

    UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    path = Path(path) if path is not None else DEFAULT_RULES_PATH
    raw = path.read_bytes()
    try:
        data = yaml.load(raw, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML catalogue {path.name}: {exc}") from exc
    validate_rules(data)
    data["_filename"] = path.name
    data["_sha256"] = sha256(raw).hexdigest()
    return data
