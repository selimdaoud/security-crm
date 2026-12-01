import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from csaf_analytics.cohort_scope import SCOPE_SCRIPT
from csaf_analytics.cohort_pdf import PDF_SCRIPT


@unittest.skipUnless(shutil.which("node"), "Node.js required")
class ProductVersionScopeTests(unittest.TestCase):
    def test_exact_multi_product_version_pairs_and_empty_scope(self):
        data = {"cohorts": [{"id": "one"}, {"id": "two"}],
                "cves": {"CVE-A": {"priority_code": "P1"}, "CVE-B": {"priority_code": "P3"}},
                "members": [
                    {"product_family": "F", "product_name": p, "product_version": v, "product_id": p+v, "cve": "CVE-A", "cohort_id": "one"}
                    for p in ("A", "B") for v in ("1", "2")
                ]}
        data["members"].append({**data["members"][0], "cohort_id": "two", "cve": "CVE-B"})
        script = "const D=" + json.dumps(data) + ";\n" + SCOPE_SCRIPT + r'''
const assert=require('node:assert/strict');
assert.equal(productVersionCatalogue(D).length,4);assert.equal(scopedMembers(D).length,5);
const selected=new Set([productVersionKey(D.members[0]),productVersionKey(D.members[3])]);
productVersionScope.keys=selected;
const rows=scopedMembers(D);assert.equal(rows.length,3);
assert(rows.every(r=>(r.product_name==='A'&&r.product_version==='1')||(r.product_name==='B'&&r.product_version==='2')));
assert(!rows.some(r=>r.product_name==='A'&&r.product_version==='2'));
assert(!rows.some(r=>r.product_name==='B'&&r.product_version==='1'));
const cohorts=scopedCohorts();assert.equal(cohorts.length,2);
assert.equal(cohorts[0].cve_count,1);assert.equal(cohorts[0].product_count,2);assert.equal(cohorts[0].finding_count,2);
assert.equal(cohorts[0].priorities.P1,1);assert.equal(cohorts[1].priorities.P3,1);
const otherFamily={...D.members[0],product_family:'Another family'};assert(!selected.has(productVersionKey(otherFamily)));
assert.notEqual(productVersionKey({...D.members[0],product_version:'',product_id:'x'}),productVersionKey({...D.members[0],product_version:'',product_id:'y'}));
productVersionScope.keys=new Set();assert.equal(scopedMembers(D).length,0);assert.equal(scopedCohorts().length,0);assert.equal(scopedCohorts(true).length,2);
productVersionScope.keys=null;assert.equal(scopedMembers(D).length,5);
'''
        result = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_picker_parent_checkboxes_apply_cancel_and_reset_share_one_scope(self):
        # Exercise the actual picker handlers using DOM test doubles, without
        # relying on a browser or duplicating the selection implementation.
        harness = r'''
const assert=require('node:assert/strict');
const D={cohorts:[{id:'one'},{id:'two'}],summary:{vex_only_cves:0},cves:{A:{priority_code:'P1'},B:{priority_code:'P3'}},members:[]};
for(const name of ['Product A','Product B'])for(const version of ['1','2'])D.members.push({product_family:'F',product_name:name,product_version:version,product_id:name+version,cohort_id:'one',cve:'A'});
D.members.push({...D.members[0],cohort_id:'two',cve:'B'});
for(const version of ['1','2'])D.members.push({...D.members[0],product_family:'Other Family',product_version:version,product_id:'other'+version});
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const decode=s=>s.replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&');
class Element{
 constructor(){this.value='';this.dataset={};this.inputs=[];this.open=false;this.checked=false;this.indeterminate=false}
 set innerHTML(html){this.html=html;this.inputs=[];for(const match of html.matchAll(/<input\b[^>]*>/g)){const tag=match[0],attr=tag.match(/data-(pdf-version|pdf-parent|pdf-family)="([^"]*)"/);if(!attr)continue;const input=new Element();input.dataset[{'pdf-version':'pdfVersion','pdf-parent':'pdfParent','pdf-family':'pdfFamily'}[attr[1]]]=decode(attr[2]);input.checked=/\schecked(?:\s|>)/.test(tag);this.inputs.push(input)}}
 get innerHTML(){return this.html||''}
 querySelectorAll(selector){return this.inputs.filter(input=>selector.includes('pdf-version')?'pdfVersion'in input.dataset:selector.includes('pdf-family')?'pdfFamily'in input.dataset:'pdfParent'in input.dataset)}
 addEventListener(name,fn){this[name]=fn}focus(){}showModal(){this.open=true}close(){this.open=false}
}
const ids=['pdf-product-dialog','pdf-product-search','pdf-product-list','pdf-selection-count','pdf-generate','product-filter-summary','product-filter-reset','metrics','pdf-picker-status','pdf-export','product-filter','product-filter-apply','pdf-picker-close','pdf-select-all','pdf-select-shown','pdf-clear'];
const elements=Object.fromEntries(ids.map(id=>[id,new Element()])), $=id=>elements[id]||null;
let selected='one',filtered=[];
function showCohort(){filtered=scopedMembers(D).filter(m=>m.cohort_id===selected)}function nav(){}
'''
        checks = r'''
$('product-filter').onclick();assert($('pdf-product-dialog').open);
assert.equal(pdfSelection.size,6);
$('pdf-clear').onclick();assert.equal(pdfSelection.size,0);assert($('pdf-generate').disabled);
const list=$('pdf-product-list'), keyA=productVersionKey(D.members[0]),keyB=productVersionKey(D.members[3]);
const a=list.inputs.find(x=>x.dataset.pdfVersion===keyA);a.checked=true;a.onchange();
const parentB=list.inputs.find(x=>x.dataset.pdfParent===pdfProductKey(D.members[2]));parentB.checked=true;parentB.onchange();
const b1=list.inputs.find(x=>x.dataset.pdfVersion===productVersionKey(D.members[2]));b1.checked=false;b1.onchange();
assert(parentB.indeterminate);assert.equal(pdfSelection.size,2);
$('product-filter-apply').onclick();assert(!$('pdf-product-dialog').open);
assert.deepEqual([...productVersionScope.keys].sort(),[keyA,keyB].sort());assert.equal(filtered.length,2);assert.equal(scopedMembers(D).length,3);
$('pdf-export').onclick();assert.deepEqual([...pdfSelection].sort(),[keyA,keyB].sort());
$('pdf-clear').onclick();$('pdf-picker-close').onclick();assert.equal(scopedMembers(D).length,3);
$('product-filter-reset').onclick();assert.equal(productVersionScope.keys,null);assert.equal(filtered.length,6);
$('product-filter').onclick();$('pdf-clear').onclick();$('product-filter-apply').onclick();assert.equal(scopedMembers(D).length,0);assert.equal(filtered.length,0);
// One click selects every product/version in a family, but leaves other families alone.
$('product-filter').onclick();$('pdf-clear').onclick();
const family=()=>list.inputs.find(x=>x.dataset.pdfFamily==='F'),otherFamily=()=>list.inputs.find(x=>x.dataset.pdfFamily==='Other Family');
family().checked=true;family().onchange();assert.equal(pdfSelection.size,4);
assert(family().checked);assert(!family().indeterminate);assert(!otherFamily().checked);
assert(list.inputs.filter(x=>'pdfParent'in x.dataset).filter(x=>JSON.parse(x.dataset.pdfParent)[0]==='F').every(x=>x.checked));
const version=list.inputs.find(x=>x.dataset.pdfVersion===keyA);version.checked=false;version.onchange();
assert(family().indeterminate);assert(!family().checked);assert.equal(pdfSelection.size,3);
otherFamily().checked=true;otherFamily().onchange();assert.equal(pdfSelection.size,5);
family().checked=false;family().onchange();assert.equal(pdfSelection.size,2);assert(otherFamily().checked);
// Searching hides versions but a family checkbox still selects the entire family.
$('pdf-product-search').value='Product B';$('pdf-product-search').input();
assert(!otherFamily());assert(!family().checked);
family().checked=true;family().onchange();assert.equal(pdfSelection.size,6);assert(family().checked);
assert.equal(list.inputs.filter(x=>'pdfVersion'in x.dataset).length,2);
$('pdf-product-search').value='';$('pdf-product-search').input();assert(otherFamily().checked);assert(family().checked);
// Individual product changes must also update the family's partial state.
const product=list.inputs.find(x=>x.dataset.pdfParent===pdfProductKey(D.members[0]));product.checked=false;product.onchange();
assert(family().indeterminate);assert(otherFamily().checked);
$('pdf-clear').onclick();assert(!family().checked);assert(!family().indeterminate);
family().checked=true;family().onchange();$('product-filter-apply').onclick();
assert.equal(productVersionScope.keys.size,4);assert.equal(scopedMembers(D).length,5);
assert(scopedMembers(D).every(row=>row.product_family==='F'));
// Cancel leaves the applied family scope unchanged; PDF uses that same scope.
$('pdf-export').onclick();assert.equal(pdfSelection.size,4);
otherFamily().checked=true;otherFamily().onchange();$('pdf-picker-close').onclick();
assert.equal(scopedMembers(D).length,5);
'''
        result = subprocess.run(["node", "-e", harness + SCOPE_SCRIPT + PDF_SCRIPT + checks], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
