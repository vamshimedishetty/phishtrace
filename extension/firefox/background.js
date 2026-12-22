'use strict';
const browserAPI = globalThis.browser || chrome;
const local = browserAPI.storage.local;
const dnr = browserAPI.declarativeNetRequest;
const origin = 'http://127.0.0.1:8091/v1/';
const isHost = h => typeof h === 'string' && h.length<=253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(h);

async function send(path,key,body){
  const res = await fetch(origin+path,{
    method:'POST',redirect:'error',cache:'no-store',credentials:'omit',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+key},
    body:JSON.stringify(body),signal:AbortSignal.timeout(6000)
  });
  const out = await res.json();
  if(!res.ok) throw new Error(out.error || 'Sync failed.');
  return out;
}
async function replaceRules(hosts){
  const rules = hosts.map((h,i)=>({
    id:i+1, priority:1, action:{type:'block'},
    condition:{
      regexFilter:'^https?://([^/?#@]*@)?'+h.replaceAll('.', '\\.')+'\\.?(:[0-9]+)?/',
      resourceTypes:['main_frame','sub_frame']
    }
  }));
  const old = await dnr.getDynamicRules();
  await dnr.updateDynamicRules({removeRuleIds:old.map(r=>r.id),addRules:rules});
}
async function run(msg={}){
  let state = await local.get(null);
  if(msg.type === 'clear'){
    await replaceRules([]);
    await local.clear();
    return {ok:true};
  }
  const key = msg.type==='pair' ? msg.key : state.key;
  if(!key) return {error:'Paste the pairing key from Protection.'};
  if(msg.type==='report'){
    const host = msg.host.trim().toLowerCase();
    if(!isHost(host)) throw new Error('Enter just the host name.');
    const data = await send('report',key,{host});
    return {ok:true,text:'Added to case #'+data.id};
  }
  const client = state.client || crypto.randomUUID().replaceAll('-','');
  const revision = msg.type==='pair' ? -1 : (state.revision ?? -1);
  const data = {client,revision,kind:'Browser'};
  const feed = await send('sync',key,data);
  if(!Number.isSafeInteger(feed.revision) || !Array.isArray(feed.hosts) ||
     feed.hosts.length>500 || !feed.hosts.every(isHost)) throw new Error('Invalid server response.');
  const changed = revision!==feed.revision || JSON.stringify(state.hosts)!==JSON.stringify(feed.hosts);
  if(changed || msg.type==='force' || (await dnr.getDynamicRules()).length!==feed.hosts.length){
    await replaceRules(feed.hosts);
    await local.set({key,client,revision:feed.revision,hosts:feed.hosts,stamp:Date.now(),error:''});
    await send('sync',key,{...data,revision:feed.revision});
  }
  await local.set({stamp:Date.now(),error:''});
  return {ok:true,text:'Rules are up to date.'};
}
let pending = Promise.resolve();
function schedule(msg){
  pending = pending.then(()=>run(msg)).catch(async err=>{
    const error = err.message==='Failed to fetch' ? 'Start PhishTrace or check the tunnel.' : err.message;
    await local.set({error});
    return {error};
  });
  return pending;
}
browserAPI.runtime.onMessage.addListener((msg,sender,reply)=>{
  if(sender.id!==browserAPI.runtime.id) return false;
  schedule(msg).then(reply);
  return true;
});
browserAPI.alarms.onAlarm.addListener(a=>{ if(a.name==='sync') schedule({}); });
function start(){
  browserAPI.alarms.create('sync',{periodInMinutes:1});
  schedule({type:'force'});
}
browserAPI.runtime.onStartup.addListener(start);
browserAPI.runtime.onInstalled.addListener(start);
