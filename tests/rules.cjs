// Mock only extension APIs. Send the real extension's synchronization messages to the local test server.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const cfg=JSON.parse(fs.readFileSync(0,'utf8'));
const firefoxDir=path.join(__dirname,'../extension/firefox');
const manifest=JSON.parse(fs.readFileSync(path.join(firefoxDir,'manifest.json'),'utf8'));
assert.equal(manifest.browser_specific_settings.gecko.strict_min_version,'128.0');
assert(manifest.permissions.includes('declarativeNetRequest'));
// Firefox 128–132 needs an enabled static ruleset for reliable dynamic rule updates.
const bootstrap=manifest.declarative_net_request.rule_resources.find(rule=>rule.enabled);
assert(bootstrap,'Missing Firefox compatibility ruleset');
assert.deepEqual(JSON.parse(fs.readFileSync(path.join(firefoxDir,bootstrap.path),'utf8')),[]);
function client(name){
  const state={}, change=()=>{}, listener={addListener:change};
  let rules=[];
  const browser={storage:{local:{get:async()=>({...state}),set:async d=>Object.assign(state,d),clear:async()=>Object.keys(state).forEach(k=>delete state[k])}},
    declarativeNetRequest:{getDynamicRules:async()=>rules,updateDynamicRules:async d=>{rules=rules.filter(r=>!d.removeRuleIds.includes(r.id)).concat(d.addRules);}},
    runtime:{onMessage:listener,onStartup:listener,onInstalled:listener},alarms:{onAlarm:listener}};
  const ctx=vm.createContext({browser,crypto:require('node:crypto').webcrypto,AbortSignal,
    fetch:(url,opts)=>fetch(url.replace(':8091/',':'+cfg.port+'/'),opts)});
  const source=fs.readFileSync(path.join(__dirname,'../extension',name,'background.js'),'utf8');
  vm.runInContext(source,ctx);
  return {update:async m=>{const reply=await ctx.schedule(m);assert(!reply.error,reply.error);return reply;},
          rules:()=>rules,blocked:url=>rules.some(r=>r.action.type==='block' && new RegExp(r.condition.regexFilter,'i').test(url))};
}
async function admin(data){
  const res=await fetch('http://127.0.0.1:'+cfg.admin+'/api/protection',data?{method:'POST',headers:{'Content-Type':'application/json','X-PhishTrace':cfg.token},body:JSON.stringify(data)}:{});
  assert.equal(res.status,200);return res.json();
}
(async()=>{
  const a=client('chromium'), b=client('firefox'), host='review.example.test';
  for(const c of [a,b])await c.update({type:'pair',key:cfg.key});
  await a.update({type:'report',host});
  const id=(await admin()).cases[0].id;
  assert.equal(b.rules().length,0);
  await admin({task:'decision',action:'confirm',host,id});
  for(const c of [a,b]){
    await c.update({});
    assert.equal(c.rules().length,1);
    assert(c.blocked('https://'+host+'/index'));
    assert(c.blocked('http://'+host+':9030/'));
    assert(!c.blocked('https://'+host+'.example/'));
    assert(!c.blocked('https://extra.'+host+'/'));
    assert(!c.blocked('https://safe.test/?q='+host));
  }
  await admin({task:'decision',action:'revoke',host,id});
  await b.update({type:'force'});assert.equal(b.rules().length,0);
  await a.update({type:'clear'});assert.equal(a.rules().length,0);
})().catch(e=>{console.error(e);process.exitCode=1;});
