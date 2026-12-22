const api=globalThis.browser||chrome;
const el=id=>document.getElementById(id);
async function refresh(text=''){
  const state=await api.storage.local.get(null);
  el('status').textContent=state.key ? (state.hosts.length+' active rules · revision '+state.revision+' · synced '+new Date(state.stamp).toLocaleTimeString()) : 'Connect to your local PhishTrace app.';
  el('pair').hidden=!!state.key;
  el('paired').hidden=!state.key;
  el('note').textContent=text || state.error || '';
}
async function call(msg){
  el('note').textContent='Working…';
  try {
    const reply=await api.runtime.sendMessage(msg);
    await refresh(reply.error || reply.text);
  }catch(e){el('note').textContent=e.message;}
}
el('sync').onclick=()=>call({type:'force'});
el('clear').onclick=()=>call({type:'clear'});
el('pair').onsubmit=e=>{e.preventDefault();call({type:'pair',key:el('key').value.trim()});el('key').value='';};
el('report').onsubmit=e=>{e.preventDefault();call({type:'report',host:el('host').value});};
refresh();
