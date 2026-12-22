'use strict';
const host=location.hash.slice(1);
if(host.length<=253 && /^[a-z0-9.-]+$/.test(host)){
  const label=document.getElementById('host');
  label.textContent=host;
  label.hidden=false;
  if(host==='verify.riverbank.test'){
    document.getElementById('advice').textContent=
      'Demo complete. Firefox recognised the test domain on your blocklist. You can revoke the demo rule in Protection.';
  }
}
document.getElementById('close').onclick=async()=>{
  const tab=await browser.tabs.getCurrent();
  if(tab)await browser.tabs.remove(tab.id);
};
