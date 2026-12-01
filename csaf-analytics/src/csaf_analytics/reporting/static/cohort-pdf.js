
// Product keys include the family to keep identically named products distinct.
function pdfProductKey(row){return JSON.stringify([row.product_family||'',row.product_name||''])}
function pdfProductCatalogue(data){
 const products=new Map();for(const row of data.members){const key=pdfProductKey(row);if(!products.has(key))products.set(key,{key,name:row.product_name,family:row.product_family,cves:new Set(),versions:[]});products.get(key).cves.add(row.cve)}
 for(const version of productVersionCatalogue(data))products.get(JSON.stringify([version.family||'',version.name||''])).versions.push(version);
 return [...products.values()].sort((a,b)=>a.family.localeCompare(b.family)||a.name.localeCompare(b.name));
}
function pdfSelectedGroups(data,selectedKeys){
 return data.cohorts.map(cohort=>{
  const products=new Map();
  for(const row of scopedMembers(data,selectedKeys)){if(row.cohort_id!==cohort.id)continue;
   const key=pdfProductKey(row);if(!products.has(key))products.set(key,{key,name:row.product_name,family:row.product_family,cves:new Map()});
   const product=products.get(key);if(!product.cves.has(row.cve))product.cves.set(row.cve,[]);product.cves.get(row.cve).push(row);
  }
  return {cohort,products:[...products.values()].sort((a,b)=>a.family.localeCompare(b.family)||a.name.localeCompare(b.name))};
 }).filter(group=>group.products.length);
}
function pdfScore(row){return row.cvss_score==null||row.cvss_score===''?'Not provided for this product entry':String(row.cvss_score)}
function renderSelectedProductsPdf(data,selectedKeys){
 const groups=pdfSelectedGroups(data,selectedKeys),members=groups.flatMap(g=>g.products.flatMap(p=>[...p.cves.values()].flat()));
 const versionCount=new Set(members.map(productVersionKey)).size,productCount=new Set(members.map(pdfProductKey)).size,cveCount=new Set(members.map(m=>m.cve)).size;
 const contents=groups.length?`<nav class="pdf-toc" id="pdf-contents" aria-label="Table of contents"><h2>Table of contents</h2><ol>${groups.map(({cohort},index)=>`<li><a href="#pdf-cohort-${index+1}">${esc(cohort.title)}</a></li>`).join('')}</ol></nav>`:'';
 const body=groups.map(({cohort,products},index)=>`<section class="pdf-cohort" id="pdf-cohort-${index+1}"><h2>${esc(cohort.title)}</h2><p class="question">${esc(cohort.question)}</p>${products.map(product=>`<article class="pdf-product"><h3>${esc(product.name)}</h3><p class="meta">Product family: ${esc(product.family)} | ${product.cves.size} distinct CVEs</p>${[...product.cves].sort(([a],[b])=>a.localeCompare(b)).map(([id,rows])=>`<section class="pdf-cve"><h4>${esc(id)}${data.cves[id]?.kev===true?' <span class="kev">Known exploited vulnerability</span>':''}</h4>${rows.map(row=>`<div class="pdf-finding"><p><strong>Version:</strong> ${esc(row.product_version||'Not specified')}<br><strong>Component:</strong> ${esc(row.component_name||row.third_party_component||'Not specified')}<br><strong>Status:</strong> ${esc(row.status||'Not specified')}</p><p class="description">${esc(row.description||'A product-specific description could not be matched reliably. Check the original advisory for details.')}</p><table><tbody><tr><th>CVSS score</th><td><strong class="pdf-score">${esc(pdfScore(row))}</strong></td></tr><tr><th>CVSS vector</th><td class="vector">${esc(row.cvss_vector||'Not provided for this product entry')}</td></tr></tbody></table><p class="source-id">CSAF product ID: ${esc(row.product_id)}</p></div>`).join('')}</section>`).join('')}</article>`).join('')}</section>`).join('');
 return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Selected products - ${esc(data.advisory.reference)}</title><style>@@asset:static/cohort-print.css@@</style></head><body><div class="print-tools"><button type="button" onclick="window.print()">Save as PDF / Print</button><span>Choose Save as PDF in your browser's print dialog.</span></div><header><h1>${esc(data.advisory.title)}</h1><p><strong>Selected products:</strong> ${productCount} | <strong>Product/version groups:</strong> ${versionCount} | <strong>Distinct CVEs:</strong> ${cveCount} | <strong>Cohorts:</strong> ${groups.length} | <strong>Findings:</strong> ${members.length}</p><p class="meta">PDF generated: ${esc(new Date().toISOString().replace('T',' ').replace(/\.\d{3}Z$/,' UTC'))}</p><p class="meta">Advisory: ${esc(data.advisory.reference)} | Revision: ${esc(data.advisory.revision||'Not specified')} | Vulnerability information observed: ${esc(data.observation_date||'Not specified')}</p><p class="scope-note">Only selected product/version groups from this report are included, across their cohorts. A CVE can appear under several products or cohorts. Scores and vectors below apply to each product entry; a missing value is not replaced with another product's score.</p><p class="report-source">Source batch: ${esc(data.batch_id)}<br>Grouping rules: version ${esc(data.rule_version)} | Catalogue SHA-256: ${esc(data.rule_catalogue?.sha256||'Not recorded')}</p></header>${contents}${body||'<p>No findings match the selected products.</p>'}</body></html>`;
}
const pdfProducts=pdfProductCatalogue(D),pdfSelection=new Set(),pdfPicker=$('pdf-product-dialog');
function pdfShownProducts(){
 const query=$('pdf-product-search').value.trim().toLowerCase();
 return pdfProducts.map(product=>({...product,versions:product.versions.filter(v=>(product.name+' '+product.family+' '+v.version).toLowerCase().includes(query))})).filter(p=>p.versions.length);
}
function pdfUpdateCount(){
 const members=scopedMembers(D,pdfSelection);
 $('pdf-selection-count').textContent=`${new Set(members.map(pdfProductKey)).size} products - ${pdfSelection.size} version groups - ${new Set(members.map(m=>m.cve)).size} CVEs - ${members.length} findings`;
 $('pdf-generate').disabled=pdfSelection.size===0;
}
function pdfFamilyVersions(family){return pdfProducts.filter(product=>(product.family||'')===family).flatMap(product=>product.versions)}
function pdfUpdateParents(){
 const shown=pdfShownProducts();
 $('pdf-product-list').querySelectorAll('input[data-pdf-parent]').forEach(input=>{const product=shown.find(p=>p.key===input.dataset.pdfParent),count=product.versions.filter(v=>pdfSelection.has(v.key)).length;input.checked=count===product.versions.length;input.indeterminate=count>0&&count<product.versions.length});
 $('pdf-product-list').querySelectorAll('input[data-pdf-family]').forEach(input=>{const versions=pdfFamilyVersions(input.dataset.pdfFamily),count=versions.filter(v=>pdfSelection.has(v.key)).length;input.checked=count===versions.length;input.indeterminate=count>0&&count<versions.length});
}
function pdfRenderProducts(){
 const families=new Map();for(const product of pdfShownProducts()){if(!families.has(product.family))families.set(product.family,[]);families.get(product.family).push(product)}
 $('pdf-product-list').innerHTML=[...families].map(([family,products])=>`<section class="pdf-product-family"><h3><label class="pdf-product-option pdf-family-parent"><input type="checkbox" data-pdf-family="${esc(family||'')}" aria-label="${esc('Select all products and versions in '+(family||'Unspecified family'))}" title="Includes all products and versions in this family, even those hidden by search"><span>${esc(family||'Unspecified family')}<small class="muted">All products / versions · ${pdfFamilyVersions(family||'').length} version groups</small></span></label></h3>${products.map(p=>`<div class="pdf-product-group"><label class="pdf-product-option pdf-product-parent"><input type="checkbox" data-pdf-parent="${esc(p.key)}"><span>${esc(p.name)}<small class="muted"> - ${p.versions.length} versions shown</small></span></label><div class="pdf-version-options">${p.versions.map(v=>`<label class="pdf-product-option"><input type="checkbox" data-pdf-version="${esc(v.key)}" ${pdfSelection.has(v.key)?'checked':''}><span>${esc(v.version)}</span></label>`).join('')}</div></div>`).join('')}</section>`).join('')||'<p>No products or versions match your search.</p>';
 $('pdf-product-list').querySelectorAll('input[data-pdf-version]').forEach(input=>input.onchange=()=>{if(input.checked)pdfSelection.add(input.dataset.pdfVersion);else pdfSelection.delete(input.dataset.pdfVersion);pdfUpdateParents();pdfUpdateCount()});
 $('pdf-product-list').querySelectorAll('input[data-pdf-parent]').forEach(input=>input.onchange=()=>{const product=pdfShownProducts().find(p=>p.key===input.dataset.pdfParent);for(const version of product.versions){if(input.checked)pdfSelection.add(version.key);else pdfSelection.delete(version.key)}$('pdf-product-list').querySelectorAll('input[data-pdf-version]').forEach(box=>box.checked=pdfSelection.has(box.dataset.pdfVersion));pdfUpdateParents();pdfUpdateCount()});
 $('pdf-product-list').querySelectorAll('input[data-pdf-family]').forEach(input=>input.onchange=()=>{for(const version of pdfFamilyVersions(input.dataset.pdfFamily)){if(input.checked)pdfSelection.add(version.key);else pdfSelection.delete(version.key)}$('pdf-product-list').querySelectorAll('input[data-pdf-version]').forEach(box=>box.checked=pdfSelection.has(box.dataset.pdfVersion));pdfUpdateParents();pdfUpdateCount()});
 pdfUpdateParents();pdfUpdateCount();
}
function refreshProductVersionScope(){
 const members=scopedMembers(D),versions=new Set(members.map(productVersionKey)).size,products=new Set(members.map(pdfProductKey)).size;
 $('product-filter-summary').textContent=productVersionScope.keys===null?`All products / versions (${products} products, ${versions} version groups)`:`Filter: ${products} products / ${versions} version groups`;
 $('product-filter-reset').disabled=productVersionScope.keys===null;
 $('metrics').innerHTML=[['Matching cohorts',scopedCohorts().length],['Distinct affected CVEs',new Set(members.map(m=>m.cve)).size],['Oracle products',products],['Source VEX-only CVEs excluded',D.summary.vex_only_cves]].map(([t,n])=>`<div class="metric"><strong>${n.toLocaleString()}</strong><span class="muted">${t}</span></div>`).join('');
 if(selected!=null)showCohort();else nav();
}
function applyProductVersionSelection(){
 const all=productVersionCatalogue(D);
 productVersionScope.keys=pdfSelection.size===all.length&&all.every(v=>pdfSelection.has(v.key))?null:new Set(pdfSelection);
 refreshProductVersionScope();
}
function pdfOpenPicker(){
 pdfSelection.clear();for(const version of productVersionCatalogue(D))if(productVersionScope.keys===null||productVersionScope.keys.has(version.key))pdfSelection.add(version.key);
 $('pdf-product-search').value='';pdfRenderProducts();$('pdf-picker-status').textContent='';pdfPicker.showModal();$('pdf-product-search').focus();
}
$('pdf-export').onclick=pdfOpenPicker;
$('product-filter').onclick=pdfOpenPicker;
if($('pdf-export-assessment'))$('pdf-export-assessment').onclick=pdfOpenPicker;
if($('product-filter-assessment'))$('product-filter-assessment').onclick=pdfOpenPicker;
$('product-filter-reset').onclick=()=>{productVersionScope.keys=null;refreshProductVersionScope()};
$('product-filter-apply').onclick=()=>{applyProductVersionSelection();pdfPicker.close()};
$('pdf-picker-close').onclick=()=>pdfPicker.close();
$('pdf-product-search').addEventListener('input',pdfRenderProducts);
$('pdf-select-all').onclick=()=>{for(const v of productVersionCatalogue(D))pdfSelection.add(v.key);pdfRenderProducts()};
$('pdf-select-shown').onclick=()=>{for(const p of pdfShownProducts())for(const v of p.versions)pdfSelection.add(v.key);pdfRenderProducts()};
$('pdf-clear').onclick=()=>{pdfSelection.clear();pdfRenderProducts()};
refreshProductVersionScope();
// Keep export usable when browser policy or an extension prevents a new window.
function pdfOpenInlinePreview(html){
 const dialog=document.createElement('dialog');dialog.className='pdf-inline-preview';dialog.setAttribute('aria-label','Selected products PDF preview');
 const heading=document.createElement('h2');heading.textContent='Selected products PDF preview';
 const toolbar=document.createElement('div');toolbar.className='pdf-inline-tools';
 const printButton=document.createElement('button');printButton.type='button';printButton.textContent='Save as PDF / Print';printButton.disabled=true;
 const closeButton=document.createElement('button');closeButton.type='button';closeButton.textContent='Close preview';
 const status=document.createElement('p');status.setAttribute('role','status');status.textContent='A new window could not be opened. Preparing the document here instead…';
 const frame=document.createElement('iframe');frame.title='Selected products print document';
 frame.addEventListener('load',()=>{printButton.disabled=false;status.textContent='Document ready. Choose Save as PDF / Print, then Save as PDF in the print dialog.'});
 printButton.onclick=()=>{try{frame.contentWindow.focus();frame.contentWindow.print()}catch(error){status.textContent='Printing could not start. Focus the document below and use your browser’s Print command.';console.error(error)}};
 closeButton.onclick=()=>dialog.close();dialog.addEventListener('close',()=>dialog.remove(),{once:true});
 toolbar.append(printButton,closeButton);dialog.append(heading,toolbar,status,frame);document.body.append(dialog);
 frame.srcdoc=html;dialog.showModal();closeButton.focus();
}
$('pdf-generate').onclick=()=>{
 if(!pdfSelection.size)return;
 let html;
 try{html=renderSelectedProductsPdf(D,pdfSelection)}catch(error){$('pdf-picker-status').textContent='The PDF document could not be generated. Please try a smaller selection.';console.error(error);return}
 let printWindow=null;
 try{printWindow=window.open('','_blank')}catch(error){console.warn('Print window unavailable',error)}
 if(!printWindow||printWindow.closed){applyProductVersionSelection();pdfPicker.close();pdfOpenInlinePreview(html);return}
 try{
  printWindow.opener=null;printWindow.document.open();printWindow.document.write(html);printWindow.document.close();
  const print=()=>{const ready=printWindow.document.fonts?.ready||Promise.resolve();ready.then(()=>printWindow.requestAnimationFrame(()=>{if(!printWindow.closed){printWindow.focus();printWindow.print()}})).catch(error=>console.warn('Automatic printing unavailable; use Save as PDF / Print in the document.',error))};
  if(printWindow.document.readyState==='complete')print();else printWindow.addEventListener('load',print,{once:true});
  applyProductVersionSelection();pdfPicker.close();
 }catch(error){console.warn('Using inline PDF preview',error);try{printWindow.close()}catch{}applyProductVersionSelection();pdfPicker.close();pdfOpenInlinePreview(html)}
};
