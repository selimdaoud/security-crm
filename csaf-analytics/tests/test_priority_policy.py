"""Priority v4: technical P2 floor with finding-scoped evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from csaf_analytics import phase0, report_model
from csaf_analytics.reporting.assets import asset_text
from test_csaf_phase0 import sample_csaf

VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'


class PriorityPolicyTests(unittest.TestCase):
    def priority(self, **overrides):
        data = dict(cvss_score=10, cvss_vector=VECTOR, pre_auth=True,
                    kev=False, epss=.00483, epss_percentile=.34228, public_exploits=0)
        data.update(overrides)
        tier, reason = report_model._decision_tier(data)
        return report_model._business_priority(tier)[0], tier, reason

    def findings(self):
        return phase0.extract_findings(sample_csaf(), 'batch', 'hash', 'sample.json', '')

    def build(self, findings):
        return report_model.build_report_data(findings, [], {}, '2026-12-01T10:00:00Z')

    def test_cve_2026_114835_is_p2_with_low_epss_and_no_exploit_signal(self):
        priority, tier, reason = self.priority()
        self.assertEqual((priority, tier), ('P2', 6))
        self.assertIn('Critical network exposure', reason)
        self.assertIn('without authentication or user interaction', reason)

    def test_p1_and_existing_p2_signals_keep_precedence(self):
        for overrides in ({'kev': True}, {'epss': .70}):
            self.assertEqual(self.priority(**overrides)[:2], ('P1', 1))
        for overrides, tier in [({'public_exploits': 1}, 3), ({'epss_percentile': .95}, 4),
                                ({'public_exploits': 1, 'pre_auth': False}, 5)]:
            self.assertEqual(self.priority(**overrides)[:2], ('P2', tier))

    def test_each_condition_required_and_missing_metrics_are_unknown(self):
        cases = [dict(cvss_score=8.9), dict(cvss_score=None), dict(cvss_score=''),
                 dict(cvss_score=float('nan')), dict(cvss_score=float('inf')),
                 dict(cvss_vector=''), dict(cvss_vector=None),
                 dict(cvss_vector=VECTOR.replace('AV:N', 'AV:L')),
                 dict(cvss_vector=VECTOR.replace('AC:L', 'AC:H')),
                 dict(cvss_vector=VECTOR.replace('PR:N', 'PR:L')),
                 dict(cvss_vector=VECTOR.replace('UI:N', 'UI:R')),
                 dict(cvss_vector=VECTOR.replace('/UI:N', '')),
                 dict(cvss_vector=VECTOR + '/AV:L'),
                 dict(cvss_vector=VECTOR.replace('CVSS:3.1', 'CVSS:4.0'))]
        for case in cases:
            with self.subTest(case=case):
                self.assertEqual(self.priority(**case)[0], 'P3')
        self.assertEqual(self.priority(cvss_score=9.0)[0], 'P2')
        self.assertEqual(self.priority(cvss_vector=VECTOR.replace('3.1', '3.0'))[0], 'P2')
        self.assertEqual(self.priority(cvss_vector=VECTOR.replace('S:C', 'S:U'))[0], 'P2')

    def test_no_score_vector_or_authentication_mix_across_findings(self):
        rows = [r for r in self.findings() if r['status'] == 'known_affected']
        first = rows[0]
        first.update(cvss_score=10, cvss_vector=VECTOR.replace('PR:N', 'PR:H'), pre_auth=0)
        second = deepcopy(first)
        second.update(product_id='second', cvss_score=5, cvss_vector=VECTOR, pre_auth=1)
        data = self.build([first, second])
        cve = data['cves'][0]
        self.assertFalse(cve['critical_network_exposure'])
        self.assertEqual(cve['priority_code'], 'P3')
        self.assertTrue(all(v['priority_code'] not in {'P1', 'P2'} for p in data['products'] for v in p['versions']))

    def test_any_qualifying_finding_promotes_cve_but_only_its_product(self):
        rows = [r for r in self.findings() if r['status'] == 'known_affected']
        first = rows[0]
        first.update(cvss_score=10, cvss_vector=VECTOR.replace('AC:L', 'AC:H'))
        second = deepcopy(first)
        second.update(product_id='second', cvss_score=9, cvss_vector=VECTOR)
        data = self.build([first, second])
        cve = data['cves'][0]
        self.assertTrue(cve['critical_network_exposure'])
        self.assertEqual(cve['priority_code'], 'P2')
        by_id = {v['product_id']: v for p in data['products'] for v in p['versions']}
        self.assertEqual(by_id[first['product_id']]['priority_code'], 'P3')
        self.assertEqual(by_id['second']['priority_code'], 'P2')
        self.assertEqual(data['prioritization_version'], 4)
        self.assertEqual(data['schema_version'], 8)

    def test_not_affected_evidence_cannot_promote_affected_cve(self):
        rows = self.findings()
        for row in rows:
            row.update(cvss_score=10, cvss_vector=VECTOR)
            if row['status'] == 'known_affected':
                row['cvss_vector'] = VECTOR.replace('AC:L', 'AC:H')
        cve = self.build(rows)['cves'][0]
        self.assertFalse(cve['critical_network_exposure'])
        self.assertEqual(cve['priority_code'], 'P3')

    def test_technical_p2_remains_available_when_enrichment_is_missing(self):
        cve = self.build(self.findings())['cves'][0]
        self.assertIsNone(cve['kev'])
        self.assertIsNone(cve['epss'])
        self.assertTrue(cve['critical_network_exposure'])
        self.assertEqual(cve['priority_code'], 'P2')

    def test_html_and_pdf_policy_match_shared_label_and_criteria(self):
        js = asset_text('static/advisory.js')
        self.assertNotIn('Elevated Exploitation Signals', js)
        self.assertEqual(js.count('AV:N/AC:L/PR:N/UI:N'), 2)
        self.assertEqual(report_model._business_priority(6), ('P2', 'High Remediation Priority'))


if __name__ == '__main__':
    unittest.main()
