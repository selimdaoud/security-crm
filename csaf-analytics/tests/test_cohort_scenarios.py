"""Evidence boundaries for the experimental exposure-scenario catalogue."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from csaf_analytics.cohorts import classify
from csaf_analytics.cohort_rules import DEFAULT_RULES_PATH, LEGACY_RULES_PATH, load_rules


def finding(**changes):
    return {"product_name": "Example Server", "description": "An unauthenticated attacker with network access via HTTP to compromise Example.",
            "component_name": "Core (Example Library)", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", **changes}


class ExposureScenarioTests(unittest.TestCase):
    def test_http_and_server_product_name_do_not_establish_a_receiving_role(self):
        item = classify(finding())
        self.assertEqual(item["cohort_id"], "network-no-auth")
        self.assertEqual(item["scenario_evidence"], "")
        self.assertEqual(item["protocol"], "HTTP")

    def test_high_privileges_do_not_establish_an_administration_interface(self):
        self.assertEqual(classify(finding(cvss_vector="CVSS:3.1/AV:N/PR:H/UI:N"))["cohort_id"], "network-high-priv")

    def test_explicit_receiving_feature_and_authentication(self):
        item = classify(finding(component_name="HTTP Listener (Library)"))
        self.assertEqual(item["cohort_id"], "incoming-no-auth")
        self.assertIn("HTTP Listener", item["scenario_evidence"])
        item = classify(finding(component_name="HTTP Listener", cvss_vector="CVSS:3.1/AV:N/PR:L/UI:N"))
        self.assertEqual(item["cohort_id"], "incoming-auth")

    def test_client_admin_outbound_and_processing_require_specific_evidence(self):
        cases = [
            ({"component_name": "Management Console"}, "administration"),
            ({"description": "The vulnerability allows server-side request forgery."}, "outbound"),
            ({"description": "This applies to clients running sandboxed applications that load and run untrusted code."}, "client-content"),
            ({"description": "The affected feature processes malicious documents."}, "untrusted-processing"),
        ]
        for changes, expected in cases:
            with self.subTest(expected=expected):
                item = classify(finding(**changes))
                self.assertEqual(item["cohort_id"], expected)
                self.assertTrue(item["scenario_evidence"])

    def test_human_action_does_not_imply_a_browser_or_client(self):
        item = classify(finding(cvss_vector="CVSS:3.1/AV:N/PR:N/UI:R"))
        self.assertEqual(item["cohort_id"], "network-human-action")

    def test_metrics_precede_narrative_and_missing_requirements_stay_unknown(self):
        self.assertEqual(classify(finding(cvss_vector="CVSS:3.1/AV:L/PR:L/UI:N"))["cohort_id"], "local")
        item = classify(finding(cvss_vector="", description="Network access via HTTP to compromise Example."))
        self.assertEqual(item["cohort_id"], "network-context")
        self.assertEqual(item["privileges"], "unknown")
        self.assertEqual(classify(finding(cvss_vector="", description="No access information."))["cohort_id"], "review")

    def test_multi_component_rules_use_each_notes_component_not_the_combined_label(self):
        notes = ["Vulnerability in Example (component: Management Console). Unauthenticated attacker with network access via HTTP to compromise Example.",
                 "Vulnerability in Example (component: Core). Unauthenticated attacker with network access via HTTP to compromise Example."]
        item = classify(finding(component_name="Management Console; Core", description_candidates=json.dumps(notes)))
        self.assertEqual(item["cohort_id"], "review")
        notes[1] = notes[1].replace('component: Core', 'component: Management Console (Library)')
        self.assertEqual(classify(finding(description_candidates=json.dumps(notes)))["cohort_id"], "administration")

    def test_protocol_catalogue_remains_usable(self):
        rules = load_rules(LEGACY_RULES_PATH)
        self.assertEqual(rules["schema_version"], 1)
        self.assertEqual(classify(finding(), rules)["cohort_id"], "web")

    def test_schema_two_rejects_invalid_conditions(self):
        import yaml
        original = yaml.safe_load(DEFAULT_RULES_PATH.read_text())
        for field, value in [("privileges", ["ADMIN"]), ("interaction", ["YES"]), ("description_matches", ["["]), ("component_matches", [".*"]), ("product_name", ["Server"])]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                item = copy.deepcopy(original)
                item["rules"][0]["when"][field] = value
                path = Path(tmp) / "bad.yaml"
                path.write_text(yaml.safe_dump(item))
                with self.assertRaises(ValueError):
                    load_rules(path)


if __name__ == "__main__":
    unittest.main()
