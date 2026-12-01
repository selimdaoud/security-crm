import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from csaf_analytics.cohort_pdf import PDF_SCRIPT
from csaf_analytics.cohort_scope import SCOPE_SCRIPT
from csaf_analytics.cohorts import render_html


@unittest.skipUnless(shutil.which("node"), "Node.js required for PDF renderer checks")
class CohortPdfTests(unittest.TestCase):
    def test_selection_hierarchy_and_product_specific_scores(self):
        member = {"cohort_id": "web", "product_name": "Selected Product", "product_family": "Family A",
                  "product_version": "Version 1", "product_id": "one", "component_name": "Library",
                  "cve": "CVE-2026-12345", "description": "Specific <description> & evidence",
                  "cvss_score": "8.1", "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "status": "known_affected"}
        data = {"advisory": {"title": "Test advisory", "reference": "test", "revision": "1"},
                "batch_id": "snapshot", "rule_version": 1, "observation_date": "2026-10-21",
                "cohorts": [{"id": "web", "title": "Web cohort", "question": "Network question?"},
                            {"id": "local", "title": "Local cohort", "question": "Local question?"}],
                "cves": {"CVE-2026-12345": {"cvss_score": 9.9, "kev": True}},
                "members": [member,
                            {**member, "cohort_id": "local", "product_id": "two", "cvss_score": "2.9", "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "description": "Local finding"},
                            {**member, "product_id": "three", "product_version": "Version 2", "cvss_score": "", "cvss_vector": "", "description": "Missing score finding"},
                            {**member, "product_family": "Family B", "product_id": "excluded", "description": "EXCLUDED FINDING"}]}
        helpers = PDF_SCRIPT[:PDF_SCRIPT.index("const pdfProducts=")]
        script = "const esc=v=>String(v??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"
        script += SCOPE_SCRIPT + "\nconst data=" + json.dumps(data) + ";\n" + helpers + r'''
const assert=require('node:assert/strict');
const selected=new Set([productVersionKey(data.members[0]),productVersionKey(data.members[2])]);
const catalogue=pdfProductCatalogue(data);assert.equal(catalogue.length,2);
const groups=pdfSelectedGroups(data,selected);assert.equal(groups.length,2);
assert.equal(groups[0].products.length,1);assert.equal(groups[0].products[0].cves.size,1);
const html=renderSelectedProductsPdf(data,selected);
assert(html.includes('Web cohort'));assert(html.includes('Local cohort'));assert(html.includes('CVE-2026-12345'));
assert(html.includes('Specific &lt;description&gt; &amp; evidence'));assert(html.includes('Local finding'));
assert(html.includes('8.1'));assert(html.includes('2.9'));assert(!html.includes('9.9'));
assert(html.includes(data.members[0].cvss_vector));assert(html.includes(data.members[1].cvss_vector));
assert(html.includes('Not provided for this product entry'));assert(!html.includes('EXCLUDED FINDING'));
assert(!html.includes('Family B'));assert(html.includes('Known exploited vulnerability'));
assert.equal(pdfScore({cvss_score:0}),'0');
assert.equal(pdfSelectedGroups(data,new Set()).length,0);
assert(html.includes('<h2>Table of contents</h2>'));
const targets=[...html.matchAll(/<section class="pdf-cohort" id="([^"]+)"/g)].map(m=>m[1]);
const links=[...html.matchAll(/href="#(pdf-cohort-[^"]+)"/g)].map(m=>m[1]);
assert.deepEqual(links,targets);assert.equal(new Set(targets).size,2);
assert(html.indexOf('id="pdf-contents"')<html.indexOf('<section class="pdf-cohort"'));
const justOtherFamily=renderSelectedProductsPdf(data,new Set([productVersionKey(data.members[3])]));
assert.equal((justOtherFamily.match(/href="#pdf-cohort-/g)||[]).length,1);
assert(!justOtherFamily.includes('Local cohort'));
assert(!renderSelectedProductsPdf(data,new Set()).includes('id="pdf-contents"'));
const oneVersion=renderSelectedProductsPdf(data,new Set([productVersionKey(data.members[0])]));
assert(oneVersion.includes('Local finding'));assert(!oneVersion.includes('Missing score finding'));assert(!oneVersion.includes('Version 2'));
assert(html.indexOf('<h2>Web cohort')<html.indexOf('<h3>Selected Product'));
assert(html.indexOf('<h3>Selected Product')<html.indexOf('<h4>CVE-2026-12345'));
'''
        result = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_export_script_syntax_and_unique_controls(self):
        page = render_html({})
        scripts = re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>', page, re.S)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.js"
            path.write_text("\n".join(scripts[1:]))
            subprocess.run(["node", "--check", str(path)], check=True, capture_output=True)
        for control in ("pdf-export", "pdf-product-dialog", "pdf-generate", "pdf-select-all", "pdf-clear"):
            self.assertEqual(page.count(f'id="{control}"'), 1)

    def test_export_click_falls_back_when_window_is_blocked_closed_or_throws(self):
        harness = r'''
const assert=require('node:assert/strict');
const D={advisory:{title:'Advisory',reference:'test'},cohorts:[{id:'one',title:'Cohort',question:'Guidance.'}],summary:{vex_only_cves:0},cves:{A:{priority_code:'P2'}},members:[{product_family:'Oracle E-Business Suite',product_name:'Product',product_version:'1',product_id:'p1',cohort_id:'one',cve:'A',cvss_score:10}]};
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let framePrints=0,windowPrints=0,selected=null;
class Element{
 constructor(tag='div'){this.tag=tag;this.children=[];this.value='';this.contentWindow={focus(){},print(){framePrints++}};this.open=true}
 append(...nodes){this.children.push(...nodes)}
 setAttribute(name,value){this[name]=value}
 addEventListener(name,fn){this[name]=fn}
 querySelectorAll(){return []}
 focus(){}showModal(){this.open=true}
 close(){this.open=false;if(this.onClose)this.onClose()}
 remove(){document.body.children=document.body.children.filter(x=>x!==this)}
}
const document={body:new Element('body'),createElement(tag){const e=new Element(tag);if(tag==='dialog')e.addEventListener=(name,fn)=>{if(name==='close')e.onClose=fn;else e[name]=fn};return e}};
const elements=new Map(),$=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)};
function nav(){}function showCohort(){}
let mode='blocked',lastWindow;
const window={open(){if(mode==='blocked')return null;if(mode==='closed')return {closed:true};if(mode==='throw')throw Error('Blocked');return lastWindow={closed:false,document:{readyState:'complete',fonts:{ready:Promise.resolve()},open(){},write(html){if(mode==='write-fails')throw Error('Write denied');this.html=html},close(){}},focus(){},print(){windowPrints++},requestAnimationFrame(fn){fn()},addEventListener(){},close(){this.closed=true}}}};
'''
        checks = r'''
(async()=>{
pdfSelection.add(productVersionKey(D.members[0]));
for(const value of ['blocked','closed','throw','write-fails']){
 mode=value;pdfPicker.open=true;const originalError=console.warn;console.warn=()=>{};
 $('pdf-generate').onclick();console.warn=originalError;
 assert.equal(pdfPicker.open,false);assert.equal(document.body.children.length,1);
 const dialog=document.body.children[0],frame=dialog.children.find(x=>x.tag==='iframe'),toolbar=dialog.children.find(x=>x.tag==='div');
 const [printButton,closeButton]=toolbar.children;
 assert.equal(dialog.className,'pdf-inline-preview');assert(frame.srcdoc.includes('Oracle E-Business Suite'));
 assert(frame.srcdoc.includes('CVSS score'));assert(printButton.disabled);
 frame.load();assert(!printButton.disabled);const before=framePrints;printButton.onclick();assert.equal(framePrints,before+1);
 closeButton.onclick();assert.equal(document.body.children.length,0);
}
mode='success';$('pdf-generate').onclick();await Promise.resolve();await Promise.resolve();
assert.equal(windowPrints,1);assert.equal(document.body.children.length,0);assert(lastWindow.document.html.includes('Selected products:'));
// A rendering error stays visible in the picker instead of opening a blank document.
const renderer=renderSelectedProductsPdf;renderSelectedProductsPdf=()=>{throw Error('Invalid data')};
pdfPicker.open=true;const originalError=console.error;console.error=()=>{};$('pdf-generate').onclick();console.error=originalError;
assert($('pdf-picker-status').textContent.includes('could not be generated'));assert(pdfPicker.open);renderSelectedProductsPdf=renderer;
})().catch(error=>{console.error(error);process.exitCode=1});
'''
        result = subprocess.run(["node", "-e", harness + SCOPE_SCRIPT + PDF_SCRIPT + checks], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
