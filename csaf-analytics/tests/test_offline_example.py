"""The onboarding example must use the installed API and never access HTTP."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'csaf-analytics/src'))


class OfflineExampleTests(unittest.TestCase):
    def test_example_generates_verified_reports_offline_and_can_be_repeated(self):
        spec = importlib.util.spec_from_file_location('demo_reports', ROOT / 'scripts/demo_reports.py')
        demo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(demo)
        with tempfile.TemporaryDirectory() as tmp, patch('urllib.request.urlopen', side_effect=AssertionError('Network forbidden')):
            first = demo.generate_demo(Path(tmp))
            second = demo.generate_demo(Path(tmp))
            self.assertNotEqual(first, second)
            summary = json.loads((first / 'demo-summary.json').read_text())
            self.assertTrue(summary['synthetic'])
            self.assertEqual(summary['checks']['priorities'], {'CVE-2099-0001': 'P2', 'CVE-2099-0002': 'P1'})
            for field in ['advisory_html', 'cohort_html']:
                self.assertTrue((first / summary[field]).is_file())
            self.assertIn('DEMO ONLY', (first / summary['advisory_html']).read_text())
            self.assertIn('pdfOpenInlinePreview', (first / summary['cohort_html']).read_text())


if __name__ == '__main__':
    unittest.main()
