import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from csaf_analytics.cohorts import render_html


@unittest.skipUnless(shutil.which("node"), "Node.js required")
class VersionHierarchyTests(unittest.TestCase):
    def test_family_product_version_cve_scoping_and_local_score(self):
        row = {"product_family": "Family A", "product_name": "Oracle APEX",
               "product_version": "Oracle APEX Version 24.1", "product_id": "one",
               "cve": "CVE-2026-66010", "cvss_score": "2.9", "privileges": "N", "interaction": "R"}
        rows = [row, {**row, "cve": "CVE-2026-66011"},
                {**row, "product_version": "Oracle APEX Version 24.2", "product_id": "two"},
                {**row, "product_version": "Oracle APEX Version 26.1", "product_id": "three"},
                {**row, "product_name": "Other Product", "product_id": "other"},
                {**row, "product_family": "Family B"}]
        script = re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>', render_html({}), re.S)[1]
        helpers = script[script.index("const esc="):script.index("let selected=")]
        grouping = script[script.index("function sortedCves("):script.index("function renderVersion(")]
        source = "const D={cves:{'CVE-2026-66010':{priority_code:'P1',cvss_score:9.9},'CVE-2026-66011':{priority_code:'P3'}}};\n"
        source += helpers + grouping + "\nconst rows=" + json.dumps(rows) + r''';
const assert=require('node:assert/strict'),families=groupByFamily(rows);
assert.equal(families.length,2);assert.equal(families[0].cves.length,2);
assert.equal(families[0].versions.length,4);
const apex=families[0].versions.filter(v=>v.name==='Oracle APEX');
assert.deepEqual(apex.map(v=>v.version),['Oracle APEX Version 24.1','Oracle APEX Version 24.2','Oracle APEX Version 26.1']);
assert.equal(apex[0].cves.length,2);assert.equal(apex[1].cves.length,1);
assert.equal(apex[1].cves[0][1][0].product_id,'two');
assert.equal(families[1].versions[0].findings.length,1);
assert.equal(groupByFamily(rows.filter(r=>r.product_version.endsWith('24.2')))[0].versions.length,1);
const unknown=groupByFamily([{...rows[0],product_version:'',product_id:'u1'},{...rows[0],product_version:'',product_id:'u2'}]);
assert.equal(unknown[0].versions.length,2);
const html=renderCve(apex[1].cves[0]);
assert(html.includes('Highest CVSS for this version: 2.9'));assert(!html.includes('9.9'));
assert(html.includes('Oracle APEX Version 24.2'));assert(!html.includes('Oracle APEX Version 24.1'));
assert.equal(groupByFamily([]).length,0);
'''
        result = subprocess.run(["node", "-e", source], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
