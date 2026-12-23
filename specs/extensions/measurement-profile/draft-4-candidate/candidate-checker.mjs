import {createHash,createPublicKey,verify} from 'node:crypto';
import {evaluate as historical,jcs} from '../check-fixtures.mjs';
export const CANDIDATE='x402-measurement-profile/draft-4-candidate';
const table={
 'x402.payto-nonzero':['passive',['listing','unpaid_request','paid_call','permissioned'],true],
 'x402.availability':['passive',['unpaid_request'],true,'resource'],
 'x402.challenge-correctness':['passive',['unpaid_request'],true,'resource'],
 'x402.client-intent-nonce':['passive',['paid_call','permissioned'],true,'intent'],
 'x402.seller-retry-idempotency':['permissioned',['permissioned'],true],
 'x402.replay-protection':['permissioned',['permissioned'],true],
 'x402.payto-key-storage':['permissioned',[],false],
 'x402.paid-delivery':['passive',['paid_call','permissioned'],true,'resource'],
 'x402.output-match':['passive',['paid_call','permissioned'],true,'resource']
};
export const checks=Object.entries(table).map(([id,[level]])=>({id,level}));
export const digest=x=>createHash('sha256').update(x).digest('hex');
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x), pin=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const keys=(x,allowed)=>obj(x)&&Object.keys(x).every(k=>allowed.includes(k)), nonempty=x=>typeof x==='string'&&x.trim().length>0;
const count=x=>Number.isSafeInteger(x)&&x>=0;
const time=x=>typeof x==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(x)&&Number.isFinite(Date.parse(x))&&new Date(x).toISOString()===x.replace('Z','.000Z');
const uri=x=>{try{const u=new URL(x);return typeof x==='string'&&u.protocol==='https:'&&!!u.hostname&&!u.username&&!u.password}catch{return false}};
const ref=x=>keys(x,['uri','sha256'])&&uri(x.uri)&&pin(x.sha256);
const reject=reason=>({verdict:reason,commitment:'not_evaluated',authority:'NOT_EVALUATED'});
export function evaluate(pointer,r,keySet,context={}){
 if(r?.profile!==CANDIDATE)return {verdict:historical(pointer,r,keySet),commitment:'historical',authority:'NOT_EVALUATED'};
 let bytes;try{bytes=jcs(r);jcs(pointer);jcs(keySet)}catch{return reject('invalid_unicode')};
 if(!keys(r,['profile','kid','definition','checks','not_measured','signature'])||!nonempty(r.kid)||!Array.isArray(r.checks)||!Array.isArray(r.not_measured))return reject('malformed');
 if(!pin(pointer?.sha256)||digest(bytes)!==pointer.sha256)return reject('digest_mismatch');
 const named=keySet?.keys?.filter(x=>x.kid===r.kid);if(!named||named.length!==1)return reject('key_unresolvable');
 const sig=/^ed25519:([A-Za-z0-9+/]{86}==)$/.exec(r.signature||'');if(!sig)return reject('signature_invalid');
 const {signature,...rest}=r;
 try{const {kty,crv,x}=named[0];if(!verify(null,Buffer.from(jcs(rest)),createPublicKey({key:{kty,crv,x},format:'jwk'}),Buffer.from(sig[1],'base64')))return reject('signature_invalid')}catch{return reject('signature_invalid')}
 const d=r.definition;
 if(!keys(d,['probe_level','unit','population','as_of','terms_source','method','observations','permission','committed'])||!['listing','unpaid_request','paid_call','chain_read','permissioned'].includes(d.probe_level)||!['host','resource','payment_option','payment','wallet','intent'].includes(d.unit)||!time(d.as_of)||!['header','body','both','listing','none','mixed','unobserved'].includes(d.terms_source)||!keys(d.population,['uri','sha256','size'])||!uri(d.population.uri)||!pin(d.population.sha256)||!count(d.population.size))return reject('definition_incomplete');
 for(const k of ['method','observations'])if(k in d&&!ref(d[k]))return reject('not_pinned');
 if(d.probe_level==='listing'&&['header','body','both','mixed'].includes(d.terms_source))return reject('carrier_not_observed_at_listing');
 if(d.probe_level==='permissioned'){
  const p=d.permission;
  if(!obj(p))return reject('permission_missing');
  if(!keys(p,['granted_by','scope','as_of','uri','sha256'])||!nonempty(p.granted_by)||!uri(p.uri)||!pin(p.sha256))return reject('grant_unpinned');
  if(!time(p.as_of)||Date.parse(p.as_of)>Date.parse(d.as_of))return reject('grant_time_invalid');
  if(!keys(p.scope,['population_sha256'])||p.scope.population_sha256!==d.population.sha256)return reject('grant_scope_unbound');
 }else if('permission' in d)return reject('permission_wrong_probe');
 let ids=new Set();
 for(const c of [...r.checks,...r.not_measured]){
  if(!obj(c)||!Object.hasOwn(table,c.id)||ids.has(c.id))return reject('incomplete_check_accounting');
  ids.add(c.id);if(c.level!==table[c.id][0])return reject('level_mismatch');
 }
 if(ids.size!==Object.keys(table).length)return reject('incomplete_check_accounting');
 for(const c of r.not_measured)if(!keys(c,['id','level','reason'])||(!['no_permission','out_of_scope','fetch_failed','not_defined','mapping_mismatch'].includes(c.reason)))return reject('not_measured_reason');
 const has=id=>r.checks.some(c=>c.id===id);
 for(const c of r.checks){
  if(!keys(c,['id','level','checked','failed'])||!count(c.checked)||!count(c.failed)||c.checked===0||c.failed>c.checked||c.checked>d.population.size)return reject('count_invalid');
  const [level,probes,defined,unit]=table[c.id];if(!defined||!probes.includes(d.probe_level))return reject('result_above_probe_level');
  if(unit&&d.unit!==unit)return reject('definition_unit_mismatch');
  if(c.id==='x402.payto-nonzero'&&['none','unobserved'].includes(d.terms_source))return reject('terms_unavailable');
 }
 if(has('x402.availability')||has('x402.challenge-correctness')){
  if(!ref(d.method)||!ref(d.observations))return reject('evidence_unpinned');
  if(typeof context.methodBytes!=='string'||digest(context.methodBytes)!==d.method.sha256)return reject('method_readback_missing_or_mismatched');
  let map;try{map=JSON.parse(context.methodBytes).population_mapping}catch{return reject('method_invalid')}
  if(!['identical','alias','forwarded','mismatch'].includes(map))return reject('mapping_unspecified');
  if(map==='mismatch'&&has('x402.challenge-correctness'))return reject('mismatch_must_be_unmeasured');
 }
 let commitment='not_shown';
 if('committed' in d){
  const c=d.committed;
  if(!keys(c,['digest','timestamp_uri','timestamp_sha256'])||!pin(c.digest)||!uri(c.timestamp_uri)||!pin(c.timestamp_sha256))return reject('commitment_shape');
  // The external timestamp verification is supplied by a separate trusted receiver;
  // no proof is inferred from the publisher's claim. Bind to the exact chosen subject.
  const t=context.verifiedTimestamp;
  if(obj(t)&&pin(context.expectedCommitmentDigest)&&context.expectedCommitmentDigest===c.digest&&t.digest===c.digest&&t.timestamp_sha256===c.timestamp_sha256&&time(t.time))commitment=Date.parse(t.time)<=Date.parse(d.as_of)?'shown':'after';
 }
 return {verdict:null,commitment,authority:'NOT_EVALUATED'};
}
