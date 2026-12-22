// Run the Protection page logic with minimal view objects and a real local HTTP server.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const src = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const location = new URL('http://127.0.0.1:'+src.port+'/protection');
(async()=>{
 const page = await (await fetch(location)).text();
 const nodes = new Map([...page.matchAll(/ id="([^"]+)"/g)].map(m=>[m[1],{
   value:m[1]==='filter'?'All':'',textContent:'',innerHTML:'',addEventListener(){},
 }]));
 const getElementById=id=>{assert(nodes.has(id),'No element '+id);return nodes.get(id);};
 const ctx=vm.createContext({document:{getElementById},location,URLSearchParams,confirm:()=>true,
    fetch:(url,params)=>fetch(new URL(url,location),params),setInterval(){},clearTimeout(){},setTimeout(){}});
 const code=page.match(/<script>([\s\S]*?)<\/script>/)[1];
 await vm.runInContext(code+"\nrefresh();",ctx);
 assert.match(getElementById('live').textContent,/Local/);
 const click=async id=>getElementById(id).onclick({preventDefault(){}});
 await click('load');
 assert.equal(getElementById('pending').textContent,1);
 assert.match(getElementById('campaigns').innerHTML,/login\.riverbank\.test/);
 assert.match(getElementById('cases').innerHTML,/Confirm/);
 const decide=action=>vm.runInContext("decide({preventDefault(){},target:{closest(){return {dataset:{case:current.cases[0].id,action:'"+action+"'}}}}})",ctx);
 await click('probe');assert.match(getElementById('answer').textContent,/Allowed/);
 await decide('confirm');
 assert.doesNotMatch(getElementById('cases').innerHTML,/Verify phishing for ML/);
 await click('probe');assert.match(getElementById('answer').textContent,/REFUSED/);
 await decide('revoke');
 await click('probe');assert.match(getElementById('answer').textContent,/Allowed/);
 await click('load');
 assert.equal(getElementById('pending').textContent,0);
 assert.equal(getElementById('rules').textContent,0);
 assert.equal(getElementById('compare').disabled,true);
 getElementById('host').value='training-fixture.offline';
 await getElementById('report').onsubmit({preventDefault(){}});
 await decide('dismiss');
 assert.match(getElementById('cases').innerHTML,/Verify genuine for ML/);
 await decide('genuine');
 assert.match(getElementById('mlCounts').textContent,/1 genuine/);
 assert.match(getElementById('mlPending').textContent,/1 new verified/);
 await decide('remove');
 assert.match(getElementById('mlCounts').textContent,/0 genuine/);
})().catch(e=>{console.error(e);process.exitCode=1;});
