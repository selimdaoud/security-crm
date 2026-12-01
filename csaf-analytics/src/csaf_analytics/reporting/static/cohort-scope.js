
// null means all versions; an empty set intentionally means no versions.
const productVersionScope={keys:null};
function productVersionKey(row){return JSON.stringify([row.product_family||'',row.product_name||'',row.product_version||row.product_id||''])}
function scopedMembers(data,keys=productVersionScope.keys){return keys===null?data.members:data.members.filter(row=>keys.has(productVersionKey(row)))}
function productVersionCatalogue(data){
 const versions=new Map();for(const row of data.members){const key=productVersionKey(row);if(!versions.has(key))versions.set(key,{key,name:row.product_name,family:row.product_family,version:row.product_version||`Version not specified (${row.product_id})`})}
 return [...versions.values()].sort((a,b)=>a.family.localeCompare(b.family)||a.name.localeCompare(b.name)||a.version.localeCompare(b.version,undefined,{numeric:true}));
}
function scopedCohorts(includeEmpty=false){
 const members=scopedMembers(D);
 return D.cohorts.map(cohort=>{const rows=members.filter(m=>m.cohort_id===cohort.id),ids=[...new Set(rows.map(m=>m.cve))],priorities={};for(const id of ids){const p=D.cves[id].priority_code||'Unranked';priorities[p]=(priorities[p]||0)+1}
 return {...cohort,cve_count:ids.length,product_count:new Set(rows.map(m=>JSON.stringify([m.product_family,m.product_name]))).size,finding_count:rows.length,priorities};}).filter(c=>includeEmpty||c.finding_count>0);
}
