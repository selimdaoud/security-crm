
'use strict';
const D=JSON.parse(document.getElementById('data').textContent), $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeURL=u=>{try{const x=new URL(u);return ['https:','http:'].includes(x.protocol)?esc(x.href):''}catch{return ''}};
const badge=p=>`<span class="badge ${['P1','P2','P3','P4'].includes(p)?p:''}">${esc(p||'Unranked')}</span>`;
const pct=v=>v==null?'Unknown':`${(v*100).toFixed(2)}%`, yes=v=>v==null?'Unknown':v?'Yes':'No';
const privilegesLabel=v=>({N:'No privileges required',L:'Limited privileges required',H:'High privileges required'}[v]||'Required privileges not specified');
const interactionLabel=v=>({N:'No action by another person required',R:'Another person must take an action'}[v]||'User involvement not specified');
// CVSS v3 metric names and values follow the FIRST specification.
const CVSS_METRICS={
 AV:['Attack Vector',{N:'Network',A:'Adjacent',L:'Local',P:'Physical'}],
 AC:['Attack Complexity',{L:'Low',H:'High'}],
 PR:['Privileges Required',{N:'None',L:'Low',H:'High'}],
 UI:['User Interaction',{N:'None',R:'Required'}],
 S:['Scope',{U:'Unchanged',C:'Changed'}],
 C:['Confidentiality Impact',{N:'None',L:'Low',H:'High'}],
 I:['Integrity Impact',{N:'None',L:'Low',H:'High'}],
 A:['Availability Impact',{N:'None',L:'Low',H:'High'}],
 E:['Exploit Code Maturity',{X:'Not Defined',U:'Unproven',P:'Proof of Concept',F:'Functional',H:'High'}],
 RL:['Remediation Level',{X:'Not Defined',O:'Official Fix',T:'Temporary Fix',W:'Workaround',U:'Unavailable'}],
 RC:['Report Confidence',{X:'Not Defined',U:'Unknown',R:'Reasonable',C:'Confirmed'}],
 CR:['Confidentiality Requirement',{X:'Not Defined',L:'Low',M:'Medium',H:'High'}],
 IR:['Integrity Requirement',{X:'Not Defined',L:'Low',M:'Medium',H:'High'}],
 AR:['Availability Requirement',{X:'Not Defined',L:'Low',M:'Medium',H:'High'}]
};
for(const key of ['AV','AC','PR','UI','S','C','I','A']){
 const [name,values]=CVSS_METRICS[key];CVSS_METRICS['M'+key]=['Modified '+name,{...values,X:'Not Defined'}];
}
function renderVector(vector){
 return vector.split('/').map(token=>{
  const [key,value]=token.split(':');let meaning;
  if(key==='CVSS')meaning=`Common Vulnerability Scoring System: version ${value}`;
  else{const metric=CVSS_METRICS[key];meaning=metric?`${metric[0]}: ${metric[1][value]||'Unknown value ('+value+')'}`:`Unknown CVSS parameter: ${token}`}
  return `<span class="cvss-token" tabindex="0" aria-label="${esc(token+' — '+meaning)}"><span>${esc(token)}</span><span class="cvss-tooltip" aria-hidden="true">${esc(meaning)}</span></span>`;
 }).join('<span class="cvss-separator">/</span>');
}
function renderVectorText(text){
 text=String(text??'');const expression=/CVSS:3\.[01](?:\/[A-Z]+:[A-Z]+)+/g;let result='',end=0;
 for(const match of text.matchAll(expression)){result+=esc(text.slice(end,match.index))+`<span class="cvss-vector">${renderVector(match[0])}</span>`;end=match.index+match[0].length}
 return result+esc(text.slice(end));
}
__SCOPE_SCRIPT__
let selected=D.cohorts[0]?.id, filtered=[];
const getCohort=()=>scopedCohorts(true).find(c=>c.id===selected);
$('rule-version').textContent=`rule version ${D.rule_version}`;
$('title').textContent=D.advisory.title.replace(/ - Oracle CSAF$/,'');
$('date').textContent=`Enrichment observed ${D.observation_date||'unknown'} · priorities policy ${D.prioritization_version??'unknown'}`;
$('metrics').innerHTML=[['Candidate cohorts',D.summary.cohorts],['Distinct affected CVEs',D.summary.affected_cves],['Oracle products',D.summary.products],['VEX-only CVEs excluded',D.summary.vex_only_cves]].map(([t,n])=>`<div class="metric"><strong>${n.toLocaleString()}</strong><span class="muted">${t}</span></div>`).join('');
$('provenance').textContent=`Source report: ${D.batch_id}. Vulnerability information observed on ${D.observation_date||'an unspecified date'}. Grouping rules: version ${D.rule_version}. The output files include a copy of these rules and file fingerprints for checking which inputs were used.`;
function nav(){ $('cohorts').innerHTML=scopedCohorts().map(c=>`<button data-id="${esc(c.id)}" aria-pressed="${c.id===selected}">${esc(c.title)}<small>${c.cve_count} CVEs · ${c.product_count} products</small>${Object.entries(c.priorities).sort().map(([p,n])=>badge(p)+`<small style="display:inline">${n} </small>`).join('')}</button>`).join('');$('cohorts').querySelectorAll('button').forEach(b=>b.onclick=()=>{selected=b.dataset.id;showCohort()})}
function showCohort(){const c=getCohort();if(!c){$('results').textContent='No affected findings in this bundle.';return}nav();$('cohort-title').textContent=c.title;$('cohort-meta').textContent=`${c.cve_count} distinct CVEs · ${c.product_count} products · ${c.finding_count} affected findings in the selected product/version scope`;$('question').textContent=c.question;$('checks').innerHTML=c.checks.map(x=>`<li>${esc(x)}</li>`).join('');$('refinement').innerHTML=c.requires_refinement?'<p class="note">This group needs more information about the affected feature or its role before one exposure assessment can safely be reused.</p>':'';const old=$('family').value;$('family').innerHTML='<option value="">All families</option>'+[...new Set(scopedMembers(D).filter(m=>m.cohort_id===selected).map(m=>m.product_family))].sort().map(f=>`<option value="${esc(f)}">${esc(f)}</option>`).join('');if([...$('family').options].some(o=>o.value===old))$('family').value=old;render()}
function sortedCves(rows){
 const groups=new Map();for(const row of rows){if(!groups.has(row.cve))groups.set(row.cve,[]);groups.get(row.cve).push(row)}
 return [...groups].sort((a,b)=>(D.cves[a[0]].priority_code||'P9').localeCompare(D.cves[b[0]].priority_code||'P9')||a[0].localeCompare(b[0]));
}
function priorityCounts(cves){const priorities={};for(const [id] of cves){const p=D.cves[id].priority_code||'Unranked';priorities[p]=(priorities[p]||0)+1}return priorities}
function groupByFamily(rows){
 const families=new Map();for(const row of rows){const name=row.product_family||'Unspecified family';if(!families.has(name))families.set(name,[]);families.get(name).push(row)}
 return [...families].sort(([a],[b])=>a.localeCompare(b)).map(([name,findings])=>{
  const versionMap=new Map();
  for(const row of findings){const key=JSON.stringify([row.product_name,row.product_version||row.product_id]);if(!versionMap.has(key))versionMap.set(key,{name:row.product_name,version:row.product_version||'Version not specified',findings:[]});versionMap.get(key).findings.push(row)}
  const versions=[...versionMap.values()].sort((a,b)=>a.name.localeCompare(b.name)||a.version.localeCompare(b.version,undefined,{numeric:true})).map(version=>({...version,cves:sortedCves(version.findings)}));
  const cves=sortedCves(findings);
  return {name,findings,cves,versions,priorities:priorityCounts(cves),productCount:new Set(findings.map(m=>m.product_name)).size};
 });
}
function renderCve([id,rows]){const c=D.cves[id],scores=rows.filter(m=>m.cvss_score!=null&&m.cvss_score!==''&&Number.isFinite(Number(m.cvss_score))).map(m=>Number(m.cvss_score)),versionScore=scores.length?Math.max(...scores):null,auth=[...new Set(rows.map(m=>privilegesLabel(m.privileges)))].sort().join(' / '),ui=[...new Set(rows.map(m=>interactionLabel(m.interaction)))].sort().join(' / ');return `<details class="cve-group"><summary>${badge(c.priority_code)}<strong>${esc(id)}</strong><span class="summarytext muted">${new Set(rows.map(m=>m.product_name)).size} products · ${rows.length} product/version entries · ${esc(auth)} · ${esc(ui)}</span><span class="risk-score risk-score-epss" title="EPSS estimates exploitation probability over the next 30 days"><span class="risk-score-label">EPSS</span><strong>${pct(c.epss)}</strong></span><span class="risk-score risk-score-cvss" title="Highest CVSS for this version: ${esc(versionScore??'Not provided')}"><span class="risk-score-label">CVSS · this version</span><strong>${esc(versionScore??'Not provided')}</strong></span></summary><div class="detailbody"><p>${esc(c.decision_reason||'No source priority available')}</p><p class="muted"><span class="${c.kev===true?'kev-yes':''}">KEV: ${yes(c.kev)}</span> · NVD exploit-tagged references: ${esc(c.public_exploits??'Unknown')} · VEX context: ${esc(c.vex_state||'unknown')}</p>${rows.map(m=>`<div class="finding"><strong>${esc(m.product_name)}</strong><p>${esc(m.product_version)} · ${esc(m.product_family)}</p><p>Component: ${esc(m.component_name||m.third_party_component||'Unspecified')} · Protocol: ${esc(m.protocol||'Unspecified')}</p><p class="muted">Status: ${esc(m.status)} · Access: ${esc(m.access_vector)} · Attack requirements: ${esc(privilegesLabel(m.privileges))}; ${esc(interactionLabel(m.interaction))}</p><p class="muted">Rule: ${esc(m.rule_id)} · Assignment: ${esc(m.assignment_source)} — ${renderVectorText(m.assignment_evidence||'No explicit access evidence')}</p>${m.scenario_evidence?`<p class="muted">Scenario evidence: ${esc(m.scenario_evidence)}</p>`:''}<details class="finding-description"><summary><span class="when-closed">Show original finding description</span><span class="when-open">Hide original finding description</span></summary><p>${renderVectorText(m.description||'A product-specific description could not be matched reliably. Check the original advisory for details.')}</p><p class="muted">CSAF product ID: ${esc(m.product_id)}</p></details>${safeURL(m.fix_url)?`<a href="${safeURL(m.fix_url)}" target="_blank" rel="noopener noreferrer">Vendor remediation</a>`:''}</div>`).join('')}</div></details>`}
function renderVersion(panel,version,page){
 const pages=Math.max(1,Math.ceil(version.cves.length/30)),body=panel.querySelector('.version-body');
 body.innerHTML=version.cves.slice(page*30,(page+1)*30).map(renderCve).join('')+(pages>1?`<div class="bar pagination"><button data-direction="previous" ${page===0?'disabled':''}>Previous CVEs</button><span>CVEs ${page*30+1}–${Math.min((page+1)*30,version.cves.length)} of ${version.cves.length}</span><button data-direction="next" ${page>=pages-1?'disabled':''}>Next CVEs</button></div>`:'');
 body.querySelectorAll('button[data-direction]').forEach(button=>button.onclick=()=>renderVersion(panel,version,page+(button.dataset.direction==='next'?1:-1)));
}
function renderFamily(panel,family){
 const body=panel.querySelector('.family-body');
 body.innerHTML=family.versions.map(version=>{const label=version.version.startsWith(version.name+' ')?version.version.slice(version.name.length+1):version.version;return `<details class="version-group"><summary><strong>${esc(version.name)}</strong><span class="version-label">${esc(label)}</span><span class="summarytext muted">${version.cves.length} distinct CVEs · ${version.findings.length} findings</span><span>${Object.entries(priorityCounts(version.cves)).sort().map(([p,n])=>badge(p)+`<span class="muted">${n} </span>`).join('')}</span></summary><div class="version-body"></div></details>`}).join('');
 body.querySelectorAll('.version-group').forEach((versionPanel,index)=>{versionPanel.ontoggle=()=>{if(versionPanel.open&&!versionPanel.dataset.loaded){renderVersion(versionPanel,family.versions[index],0);versionPanel.dataset.loaded='true'}}});
}

function render(){
 const q=$('search').value.trim().toLowerCase(),p=$('priority').value,f=$('family').value;
 filtered=scopedMembers(D).filter(m=>m.cohort_id===selected&&(!p||(D.cves[m.cve].priority_code||'Unranked')===p)&&(!f||m.product_family===f)&&(!q||[m.cve,m.product_name,m.product_family,m.product_version,m.component_name,m.third_party_component].some(v=>v.toLowerCase().includes(q))));
 $('memberships').disabled=filtered.length===0;
 const families=groupByFamily(filtered);
 $('results-meta').textContent=`${families.length} product families · ${new Set(filtered.map(m=>m.cve)).size} distinct CVEs · ${filtered.length} matching affected findings · ${new Set(filtered.map(m=>JSON.stringify([m.product_family,m.product_name]))).size} products. Expand a family, then a product/version, to view its CVEs. A CVE can affect several versions.`;
 $('results').innerHTML=families.map(family=>`<details class="family-group"><summary><strong>${esc(family.name)}</strong><span class="summarytext muted">${family.cves.length} distinct CVEs · ${family.productCount} products · ${family.versions.length} product/version groups · ${family.findings.length} findings</span><span>${Object.entries(family.priorities).sort().map(([p,n])=>badge(p)+`<span class="muted">${n} </span>`).join('')}</span></summary><div class="family-body"></div></details>`).join('')||'<p class="empty">No findings match these filters.</p>';
 $('results').querySelectorAll('.family-group').forEach((panel,index)=>{panel.ontoggle=()=>{if(panel.open&&!panel.dataset.loaded){renderFamily(panel,families[index]);panel.dataset.loaded='true'}}});
}
['search','priority','family'].forEach(id=>$(id).addEventListener(id==='search'?'input':'change',render));
function download(name,type,text){const url=URL.createObjectURL(new Blob([text],{type})),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
$('memberships').onclick=()=>{if(!filtered.length)return;const cols=['cohort_id','rule_id','cve','priority_code','product_family','product_name','product_version','product_id','component_name','status','protocol','privileges','interaction','assignment_source','assignment_evidence','cvss_score','cvss_vector'];const cell=x=>{let s=String(x??'');if(/^[=+@\-\t\r]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"'};download('cohort-findings.csv','text/csv;charset=utf-8',[cols,...filtered.map(m=>cols.map(k=>k==='priority_code'?D.cves[m.cve].priority_code:m[k]))].map(row=>row.map(cell).join(',')).join('\r\n'))};
showCohort();
