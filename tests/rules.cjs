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
for(const api of ['webNavigation','notifications'])assert(manifest.permissions.includes(api));
assert.deepEqual(manifest.host_permissions,['http://127.0.0.1/*']);
const extensionURL=name=>'moz-extension://test/'+name;
for(const asset of ['blocked.html','blocked.js','shield.svg'])assert(fs.existsSync(path.join(firefoxDir,asset)));
function client(name){
  const state={}, change=()=>{}, listener={addListener:change};
  const pages=[],alerts=[];
  let rules=[],before,failed,denyNotification=false;
  const browser={storage:{local:{get:async()=>({...state}),set:async d=>Object.assign(state,d),clear:async()=>Object.keys(state).forEach(k=>delete state[k])}},
    declarativeNetRequest:{getDynamicRules:async()=>rules,updateDynamicRules:async d=>{rules=rules.filter(r=>!d.removeRuleIds.includes(r.id)).concat(d.addRules);}},
    runtime:{getURL:extensionURL,onMessage:listener,onStartup:listener,onInstalled:listener},alarms:{onAlarm:listener}};
  if(name==='firefox'){
    browser.webNavigation={onBeforeNavigate:{addListener:f=>{before=f;}},onErrorOccurred:{addListener:f=>{failed=f;}}};
    browser.tabs={update:async(id,opts)=>pages.push({id,url:opts.url})};
    browser.notifications={create:async(id,opts)=>{
      if(denyNotification)throw new Error('Muted');
      alerts.push({id,...opts});
    }};
  }
  const source=fs.readFileSync(path.join(__dirname,'../extension',name,'background.js'),'utf8');
  function startBackground(){
    const context=vm.createContext({browser,crypto:require('node:crypto').webcrypto,AbortSignal,URL,
      fetch:(url,opts)=>fetch(url.replace(':8091/',':'+cfg.port+'/'),opts)});
    vm.runInContext(source,context);
    return context;
  }
  let ctx=startBackground();
  return {update:async m=>{const reply=await ctx.schedule(m);assert(!reply.error,reply.error);return reply;},
          visit:(url,frameId=0)=>before({tabId:7,frameId,url}),
          error:url=>failed({tabId:7,frameId:0,url}),pages,alerts,
          restartMuted:()=>{denyNotification=true;ctx=startBackground();},
          rules:()=>rules,blocked:url=>rules.some(r=>r.action.type==='block' && new RegExp(r.condition.regexFilter,'i').test(url))};
}
async function warningPage(){
  const nodes={host:{hidden:true},advice:{},close:{}};
  let closed=null;
  const context={location:{hash:'#verify.riverbank.test'},document:{getElementById:id=>nodes[id]},
    browser:{tabs:{getCurrent:async()=>({id:12}),remove:async id=>{closed=id;}}}};
  vm.runInNewContext(fs.readFileSync(path.join(firefoxDir,'blocked.js'),'utf8'),context);
  assert.equal(nodes.host.textContent,'verify.riverbank.test');
  assert.equal(nodes.host.hidden,false);
  assert.match(nodes.advice.textContent,/Demo complete/);
  await nodes.close.onclick();
  assert.equal(closed,12);
}
async function admin(data){
  const res=await fetch('http://127.0.0.1:'+cfg.admin+'/api/protection',data?{method:'POST',headers:{'Content-Type':'application/json','X-PhishTrace':cfg.token},body:JSON.stringify(data)}:{});
  assert.equal(res.status,200);return res.json();
}
(async()=>{
  await warningPage();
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
  const demo='https://'+host+'/';
  await b.visit(demo,1);
  await b.visit('https://extra.'+host+'/');
  await b.visit('https://safe.test/?next='+demo);
  await b.visit('file:///home/user/file.html');
  await Promise.all([b.visit(demo),b.visit('https://safe.test/')]);
  assert.equal(b.pages.length,0);
  assert.equal(b.alerts.length,0);
  const sensitive='https://user:pass@'+host+'.:9030/private?otp=123456#session';
  await b.visit(sensitive);
  await b.error(sensitive);
  assert.deepEqual(b.pages,[{id:7,url:extensionURL('blocked.html#'+host)}]);
  assert.equal(b.alerts.length,1);
  assert.match(b.alerts[0].title,/Website blocked/);
  assert(!JSON.stringify(b.alerts).includes(host));
  assert(!JSON.stringify(b.alerts).includes('123456'));
  b.restartMuted();
  await b.visit(demo);
  assert.equal(b.pages.length,2);
  await admin({task:'decision',action:'revoke',host,id});
  await b.update({type:'force'});assert.equal(b.rules().length,0);
  await b.visit(demo);
  assert.equal(b.pages.length,2);
  await a.update({type:'clear'});assert.equal(a.rules().length,0);
})().catch(e=>{console.error(e);process.exitCode=1;});
