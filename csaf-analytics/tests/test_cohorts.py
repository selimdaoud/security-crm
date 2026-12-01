import copy
import hashlib
import json
import sys
import tempfile
import unittest
import re
import shutil
import subprocess
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from csaf_analytics.cohorts import build_cohort_data as build_engine, classify as classify_engine, generate, render_html
from csaf_analytics.cohort_rules import DEFAULT_RULES_PATH, LEGACY_RULES_PATH, load_rules


# Preserve the protocol-v1 regression cases while the default catalogue evolves.
def classify_legacy(row, rules=None):
    return classify_engine(row, rules if rules is not None else load_rules(LEGACY_RULES_PATH))


def build_legacy(report, findings, rules=None):
    return build_engine(report, findings, rules if rules is not None else load_rules(LEGACY_RULES_PATH))


def finding(**changes):
    row = {"cve": "CVE-2026-12345", "batch_id": "test", "source_hash": "abc",
           "product_id": "p1", "product_family": "Oracle", "product_name": "Example",
           "product_version": "1", "status": "known_affected",
           "description": "Unauthenticated attacker with network access via HTTP to compromise Example.",
           "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}
    return {**row, **changes}


def report():
    return {"schema_version": 8, "batch_id": "test", "advisory": {"source_hash": "abc"},
            "cves": [{"cve": "CVE-2026-12345", "priority_code": "P1", "kev": True},
                     {"cve": "CVE-2026-54321", "priority_code": None}]}


class CohortTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js required for renderer checks")
    def test_cvss_tooltips_decode_metrics_and_escape_surrounding_text(self):
        page = render_html({})
        script = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", page, re.S)[1]
        escape = next(line for line in script.splitlines() if line.startswith("const esc="))
        helpers = script[script.index("const CVSS_METRICS="):script.index("let selected=")]
        checks = r'''
const assert=require('node:assert/strict');
const html=renderVectorText('<img src=x> CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N. End.');
for(const expected of ['Attack Vector: Network','Attack Complexity: Low','Privileges Required: None','User Interaction: Required','Scope: Unchanged','Confidentiality Impact: High','Integrity Impact: Low','Availability Impact: None'])assert(html.includes(expected),expected);
assert(html.startsWith('&lt;img src=x&gt; '));assert(html.endsWith('. End.'));
assert.equal((html.match(/tabindex="0"/g)||[]).length,9);
assert(renderVectorText('CVSS:3.0/MAV:A/E:P/RL:O/RC:C/CR:M').includes('Modified Attack Vector: Adjacent'));
assert(renderVectorText('CVSS:3.1/AV:Z').includes('Unknown value (Z)'));
assert(renderVectorText('CVSS:3.1/ZZ:N').includes('Unknown CVSS parameter: ZZ:N'));
assert.equal(renderVectorText('Nothing <unknown>'), 'Nothing &lt;unknown&gt;');
assert.equal(renderVectorText('CVSS:4.0/AV:N'), 'CVSS:4.0/AV:N');
'''
        subprocess.run(["node", "-e", escape + "\n" + helpers + checks], check=True, capture_output=True, text=True)

    def test_vector_metrics_and_protocol_are_preserved(self):
        item = classify_legacy(finding())
        self.assertEqual((item["cohort_id"], item["privileges"], item["interaction"]), ("web", "N", "R"))
        self.assertEqual(item["assignment_source"], "cvss_vector")

    def test_explicit_description_fallback_does_not_assume_no_interaction(self):
        item = classify_legacy(finding(cvss_vector=""))
        self.assertEqual(item["cohort_id"], "web")
        self.assertEqual(item["assignment_source"], "description")
        self.assertEqual(item["privileges"], "N")
        self.assertEqual(item["interaction"], "unknown")

    def test_vector_takes_precedence_over_network_prose(self):
        item = classify_legacy(finding(cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N"))
        self.assertEqual(item["cohort_id"], "local")
        self.assertEqual(item["privileges"], "L")

    def test_multiple_component_descriptions_can_share_an_access_cohort(self):
        descriptions = [
            "Core (Cryptography): unauthenticated attacker with network access via HTTP to compromise Example. Denial of service.",
            "Microservices (pyca-cryptography): unauthenticated attacker with network access via HTTP to compromise Example. Takeover.",
        ]
        item = classify_legacy(finding(cvss_vector="", description_candidates=json.dumps(descriptions)))
        self.assertEqual(item["cohort_id"], "web")
        self.assertEqual(item["rule_id"], "oracle-web")
        self.assertEqual(item["assignment_source"], "description_consensus")
        self.assertEqual(item["privileges"], "N")
        self.assertEqual(item["interaction"], "unknown")
        self.assertEqual(item["protocol"], "HTTP")

    def test_conflicting_or_incomplete_descriptions_do_not_inherit_first_path(self):
        network = "unauthenticated attacker with network access via HTTP to compromise Example"
        for other in ("low privileged attacker with logon to the infrastructure where Example executes", "No access information available"):
            with self.subTest(other=other):
                item = classify_legacy(finding(cvss_vector="", description_candidates=json.dumps([network, other])))
                self.assertEqual(item["cohort_id"], "review")
                self.assertEqual(item["rule_id"], "fallback")
                self.assertEqual(item["access_vector"], "unknown")
                self.assertEqual(item["privileges"], "unknown")

    def test_missing_candidates_remain_compatible_and_bad_candidates_fail(self):
        self.assertEqual(classify_legacy(finding())["cohort_id"], "web")
        for value in ('not json', '{}', '[null]'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                classify_legacy(finding(description_candidates=value))

    def test_unknown_access_is_review_not_inferred_from_component(self):
        item = classify_legacy(finding(cvss_vector="", description="A flaw in Log4j.", third_party_component="Log4j"))
        self.assertEqual(item["cohort_id"], "review")
        self.assertEqual(item["access_vector"], "unknown")

    def test_all_supported_access_boundaries_and_unknown_protocol(self):
        for vector, expected in [("N", "network"), ("A", "adjacent"), ("P", "physical")]:
            with self.subTest(vector=vector):
                self.assertEqual(classify_legacy(finding(cvss_vector=f"CVSS:3.1/AV:{vector}", description=""))["cohort_id"], expected)

    def test_multi_cohort_cve_and_product_scoped_vex(self):
        rows = [finding(), finding(product_id="p2", cvss_vector="CVSS:3.1/AV:L/PR:H/UI:N"),
                finding(product_id="p3", status="known_not_affected"),
                finding(cve="CVE-2026-54321", product_id="p4", status="known_not_affected")]
        source = report()
        before = copy.deepcopy(source)
        data = build_legacy(source, rows)
        self.assertEqual(data["summary"]["affected_cves"], 1)
        self.assertEqual(sum(c["cve_count"] for c in data["cohorts"]), 2)
        self.assertEqual(data["summary"]["excluded_not_affected_findings"], 2)
        self.assertEqual(data["summary"]["vex_only_cves"], 1)
        self.assertTrue(all(c["assessment"] == "unknown" for c in data["cohorts"]))
        self.assertEqual(data["cves"]["CVE-2026-12345"]["priority_code"], "P1")
        self.assertEqual(source, before)

    def test_input_bundle_mismatch_rejected(self):
        for change in [{"batch_id": "other"}, {"source_hash": "other"}, {"cve": "CVE-2026-99999"}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                build_legacy(report(), [finding(**change)])
        with self.assertRaises(ValueError):
            build_legacy({**report(), "schema_version": 9}, [])

    def test_script_injection_cannot_escape_json_payload(self):
        data = build_legacy(report(), [finding(description='</script><script>alert("x")</script>')])
        html = render_html(data)
        self.assertNotIn('</script><script>alert', html)
        payload = html.split('<script id="data" type="application/json">', 1)[1].split('</script>', 1)[0]
        self.assertEqual(json.loads(payload), data)

    def test_generator_preserves_source_and_records_hashes(self):
        import csv
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            report_path = source / "report-data.json"
            report_path.write_text(json.dumps(report()))
            row = finding()
            with (source / "findings.csv").open("w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(row))
                writer.writeheader()
                writer.writerow(row)
            before = {p.name: p.read_bytes() for p in source.iterdir()}
            data = generate(source, root / "cohorts")
            self.assertEqual(before, {p.name: p.read_bytes() for p in source.iterdir()})
            self.assertEqual(data["provenance"]["report_data_sha256"], hashlib.sha256(before["report-data.json"]).hexdigest())
            self.assertTrue((root / "cohorts" / "cohort-view.html").exists())
            self.assertEqual((root / "cohorts" / "cohort-rules.yaml").read_bytes(), DEFAULT_RULES_PATH.read_bytes())
            with self.assertRaises(ValueError):
                generate(source, source / "nested")

    def test_custom_yaml_changes_questions_and_classification(self):
        import yaml
        config = yaml.safe_load(LEGACY_RULES_PATH.read_text())
        config["rule_version"] = 2
        config["cohorts"]["tls"]["question"] = "Custom customer question?"
        config["rules"][0]["cohort"] = "tls"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "custom.yaml"
            path.write_text(yaml.safe_dump(config))
            rules = load_rules(path)
            member = classify_legacy(finding(), rules)
            data = build_legacy(report(), [finding()], rules)
            self.assertEqual(member["cohort_id"], "tls")
            self.assertEqual(member["rule_id"], "oracle-web")
            self.assertEqual(data["cohorts"][0]["question"], "Custom customer question?")
            self.assertEqual(data["rule_version"], 2)
            self.assertEqual(data["rule_catalogue"]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_invalid_yaml_catalogues_are_rejected(self):
        import yaml
        original = yaml.safe_load(LEGACY_RULES_PATH.read_text())
        invalid = []
        for mutate in (
            lambda d: d.update(schema_version=3),
            lambda d: d.update(rule_version=True),
            lambda d: d.update(fallback_cohort="missing"),
            lambda d: d["rules"][0].update(cohort="missing"),
            lambda d: d["rules"][0]["when"].update(component=["Log4j"]),
            lambda d: d["rules"][0]["when"].update(access_vector="N"),
            lambda d: d["rules"][0].update(id=d["rules"][1]["id"]),
            lambda d: d["extraction"].update(protocol_pattern="["),
            lambda d: d["extraction"].update(protocol_pattern="no capture"),
            lambda d: d["extraction"]["access_vector"][0].update(pattern=".*"),
            lambda d: d["cohorts"]["web"].update(requires_refinement="false"),
        ):
            item = copy.deepcopy(original)
            mutate(item)
            invalid.append(yaml.safe_dump(item))
        invalid.extend(["schema_version: 1\nschema_version: 1\n", "!!python/object/apply:os.system ['false']", "[]", "rules: ["])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.yaml"
            for content in invalid:
                with self.subTest(content=content[:80]):
                    path.write_text(content)
                    with self.assertRaises(ValueError):
                        load_rules(path)

    def test_specific_protocol_rules_precede_network_fallback(self):
        self.assertEqual(classify_legacy(finding())["rule_id"], "oracle-web")
        self.assertEqual(classify_legacy(finding(description="network access via TCP to compromise Example"))["rule_id"], "oracle-network")
        self.assertEqual(classify_legacy(finding(cvss_vector="", description="No access evidence"))["rule_id"], "fallback")


if __name__ == "__main__":
    unittest.main()
