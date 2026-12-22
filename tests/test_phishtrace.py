"""Offline integration tests. Run from the project folder with python3 -m unittest discover -s tests -v."""
import http.client
import json
import os
from pathlib import Path
import socket
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer

DATA=tempfile.TemporaryDirectory()
os.environ['PHISHTRACE_STATE']=DATA.name
import webapp as app
from protection import Store, DEMO, DEMO_HOSTS, hostname, campaign_groups
from gateway import Hub
import resolver as dns

ROOT=Path(__file__).resolve().parents[1]

def request(port,path,data=None,headers=None):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=6)
    try:
        hdr=dict(headers or {})
        if isinstance(data,dict):
            hdr['Content-Type']='application/json'
            data=json.dumps(data)
        conn.request('GET' if data is None else 'POST',path,data,hdr)
        r=conn.getresponse()
        return r.status,r.read()
    finally:
        conn.close()

class Cases(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.store=Store(self.folder.name)

    def test_host_validation(self):
        self.assertEqual(hostname('  DEMO.Test. '),'demo.test')
        for bad in ('x','0.0.0.0','192.168.1.1','*.test','foo..test','https://x.test',
                    'a.test:80','-host.test','t@x.test','x.test\nbad.example','e.test/hello'):
            with self.assertRaises(ValueError): hostname(bad)

    def test_no_votes_or_auto_block(self):
        s=self.store
        with ThreadPoolExecutor(max_workers=6) as pool:
            ids=list(pool.map(lambda _:s.report('news.example'),range(20)))
        self.assertEqual(len(set(ids)),1)
        self.assertEqual(s.view()['cases'][0]['reports'],20)
        self.assertEqual(s.feed()['hosts'],[])
        s.decide('news.example','dismiss',ids[0])
        with self.assertRaises(ValueError): s.decide('news.example','confirm',ids[0])
        s.decide('news.example','reopen',ids[0])
        s.decide('news.example','confirm',ids[0])
        self.assertTrue(Store(self.folder.name).blocked('news.example'))
        self.assertFalse(s.blocked('x.news.example'))
        self.assertNotIn('x.news.example',s.hosts_text())
        self.assertEqual(s.view()['alerts'],0)
        s.decide('news.example','revoke',ids[0])
        self.assertEqual(s.feed(),{'hosts':[],'revision':2})

    def test_campaign_and_demo_clear(self):
        s=self.store
        user=s.report('keep.test')
        s.decide('keep.test','confirm',user)
        s.demo()
        v=s.view()
        self.assertEqual(len(v['campaigns']),1)
        self.assertEqual(v['campaigns'][0]['domains'],sorted(DEMO_HOSTS[:2]))
        self.assertEqual(v['alerts'],1)
        self.assertEqual(v['hosts'],['keep.test'])
        s.decide(DEMO,'confirm',s.detail(DEMO)['case']['id'])
        s.demo(remove=True)
        self.assertEqual(s.feed()['hosts'],['keep.test'])
        self.assertEqual(s.view()['campaigns'],[])

    def test_weak_evidence_ignored(self):
        both={'brand':'demo.test','dns_status':'ALIVE','ip':'192.0.2.7','registrar':'Registrar','created':'2026-04-18'}
        a=dict(both,candidate_domain='one.test')
        b=dict(both,candidate_domain='two.test')
        for override in (dict(registrar=''),dict(created=''),dict(brand='new.test'),dict(ip=''),dict(brand_owned='yes')):
            self.assertEqual(campaign_groups([a,dict(b,**override)]),[])

    def test_dns_udp_tcp_a_aaaa_and_revoke(self):
        s=self.store
        server=dns.Resolver(s,0)
        self.addCleanup(server.close)
        self.assertIn('Allowed',server.probe())
        case=s.report(DEMO)
        s.decide(DEMO,'confirm',case)
        for tcp in [True,False]:
            for t in [1,28,65]:
                req=dns.request_for(DEMO,t)
                res=dns.exchange(server.address,req,tcp)
                self.assertEqual(res[:2],req[:2])
                self.assertEqual(res[3]&15,5)
                self.assertEqual(dns.exchange(server.address,dns.request_for(DEMO_HOSTS[1]),tcp)[3]&15,0)
        self.assertEqual(s.view()['hits'],6)
        s.decide(DEMO,'revoke',case)
        self.assertIn('Allowed',server.probe())

    def test_recursive_proxy_synthetic_upstream(self):
        server=dns.Resolver(self.store,0,upstream=('127.0.0.1',1))
        self.addCleanup(server.close)
        original=dns.exchange
        def fake(addr,req,tcp):
            self.assertEqual(addr,('127.0.0.1',1))
            return req[:2]+b'\x81\x80'+req[4:]
        q=dns.request_for('lab.example')
        with patch('resolver.exchange',side_effect=fake):
            self.assertEqual(original(server.address,q)[:4],q[:2]+b'\x81\x80')
            self.assertEqual(original(server.address,q,True)[:4],q[:2]+b'\x81\x80')

    def test_no_open_resolver_or_fragments(self):
        with self.assertRaises(ValueError): dns.Resolver(self.store,0,'0.0.0.0/0')
        f=dns.Filter(self.store,None)
        self.assertEqual(f.answer(b'foo'),b'')
        self.assertEqual(f.answer(dns.request_for(DEMO)[:-2])[3]&15,1)
        self.assertEqual(f.answer(dns.request_for('other.test'))[3]&15,3)
        self.assertEqual(f.answer(dns.request_for('local.example'))[3]&15,2)

    def test_forest(self):
        if not (ROOT / "phishtrace_model.pkl").is_file():
            self.skipTest("No local model. Run train_model.py to include this integration check.")
        model,features=app.pt.load_model()
        self.assertTrue(set(features).issubset(app.pt.extract_features("https://bank.test","")))
        prob=app.pt.ml_score(model,features,"https://bank.test","")
        self.assertTrue(0 <= prob <= 1)

class HTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model_mock=None
        if not (ROOT / "phishtrace_model.pkl").is_file():
            # Let the protection tests run in a fresh checkout without private training data.
            class TestModel:
                def predict_proba(self,rows):
                    return [(0.8,0.2) for _ in rows]
            cls.model_mock=patch.object(app,"get_model",return_value=(TestModel(),["NumDots"],None))
            cls.model_mock.start()
        cls.web=ThreadingHTTPServer(('127.0.0.1',0),app.Handler)
        cls.port=cls.web.server_port
        threading.Thread(target=cls.web.serve_forever,args=(.1,),daemon=True).start()
        cls.root=tempfile.TemporaryDirectory()
        cls.orig=app.BASE
        app.BASE=cls.root.name
        shutil.copy(ROOT/'console.html',app.BASE)

    @classmethod
    def tearDownClass(cls):
        if cls.model_mock:
            cls.model_mock.stop()
        cls.web.shutdown()
        cls.web.server_close()
        app.BASE=cls.orig
        cls.root.cleanup()

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        app.STORE=Store(self.tmp.name)
        app.HUB=Hub(app.STORE).start(feed_port=0,dns_port=0)
        self.addCleanup(app.HUB.close)
        self.feed=app.HUB.feed.server_port
        self.key={'Authorization':'Bearer '+app.STORE.key()}

    def action(self,**data):
        status,body=request(self.port,'/api/protection',data,{'X-PhishTrace':app.CSRF})
        self.assertEqual(status,200,body)
        return json.loads(body)

    def test_old_and_new_tabs(self):
        for route in ('/','/run','/watchlist','/message','/message?sample=phish','/check?url=bank.test','/protection'):
            code,html=request(self.port,route)
            self.assertEqual(code,200,route)
            for link in ['Home','Run a scan','Check a link','Email &amp; SMS','Watchlist','Protection']:
                self.assertIn(link.encode(),html)
        self.assertNotIn(app.STORE.key().encode(),html)
        self.assertNotIn(b'{{TOKEN}}',html)

    def test_safety(self):
        self.assertEqual(request(self.port,'/api/protection',{'task':'demo'})[0],403)
        self.assertEqual(request(self.port,'/',None,{'Host':'wrong.test'})[0],403)
        self.assertEqual(request(self.port,'/run','brand=bank.test',{'Origin':'https://wrong.test'})[0],403)
        self.assertEqual(request(self.port,'/run','brand=--temp.test')[0],400)
        self.assertEqual(request(self.feed,'/v1/sync',{})[0],401)
        self.assertEqual(request(self.feed,'/api/protection',{'task':'pair'},self.key)[0],404)
        self.assertEqual(request(self.feed,'/v1/report',{'host':DEMO,'body':'private'},self.key)[0],400)
        self.action(task='rotate')
        self.assertEqual(request(self.feed,'/v1/sync',{},self.key)[0],401)

    def test_automatic_incident_and_exports(self):
        brand='river.test'
        app.RUNS[brand]={'running':True,'done':0,'total':0,'log':[]}
        info=dict(created='2026-06-01',age_years=.4,registrar='Demo',abuse_email='',brand_owned=False)
        with patch.object(app.pt,'check_dns',return_value='192.0.2.10'),patch.object(app.pt,'read_whois',return_value=info),patch.object(app.time,'sleep'):
            app.run_scan(brand)
        v=app.STORE.view()
        self.assertTrue(v['alerts']>0,app.RUNS[brand])
        self.assertEqual(v['hosts'],[])
        self.assertTrue(v['campaigns'])
        self.assertNotIn(b'0.0.0.0',request(self.port,'/download?brand=river&kind=blocklist')[1])
        case=v['cases'][0]
        self.action(task='decision',host=case['host'],id=case['id'],action='confirm')
        for route in ['/results?brand=river','/report?brand=river','/download?brand=river&kind=csv',
                      '/download?brand=river&kind=report','/takedown?brand=river&domain='+case['host']]:
            self.assertEqual(request(self.port,route)[0],200,route)
        self.assertIn(b'0.0.0.0',request(self.port,'/download?brand=river&kind=blocklist')[1])
        pdf=request(self.port,'/download?brand=river&kind=pdf')[1]
        self.assertTrue(pdf.startswith(b'%PDF') and b'%%EOF' in pdf)

    def test_collective_response(self):
        def sync(ident,revision):
            return json.loads(request(self.feed,'/v1/sync',{'client':ident*16,'kind':'Browser','revision':revision},self.key)[1])
        self.assertEqual(sync('a',-1)['hosts'],[])
        self.assertEqual(sync('b',0)['hosts'],[])
        rc,out=request(self.feed,'/v1/report',{'host':DEMO},self.key)
        self.assertEqual(rc,200)
        n=json.loads(out)['id']
        self.assertEqual(sync('b',0)['hosts'],[])
        self.action(task='decision',action='confirm',id=n,host=DEMO)
        for c in 'ab':
            self.assertEqual(sync(c,0)['hosts'],[DEMO])
            sync(c,1)
        self.assertEqual(self.action(task='probe')['result'],'REFUSED · blocked')
        status=json.loads(request(self.port,'/api/protection')[1])
        self.assertEqual(len(status['clients']),2)
        self.assertTrue(all(c['revision']==1 for c in status['clients']))
        self.assertTrue(json.loads(request(self.port,'/api/check?domain='+DEMO)[1])['blocked'])
        message=request(self.port,'/message',urlencode({'text':'Go to https://'+DEMO+'/'}))[1]
        self.assertIn(b'Confirmed block',message)
        self.assertIn(b'Confirmed by reviewer',request(self.port,'/api/evidence?host='+DEMO)[1])
        self.action(task='decision',action='revoke',id=n,host=DEMO)
        self.assertIn('Allowed',self.action(task='probe')['result'])
        self.assertEqual(sync('b',1),dict(revision=2,hosts=[]))

    def test_new_page_logic(self):
        if not shutil.which('node'):
            self.skipTest('Optional Node test')
        p=subprocess.run(['node',str(ROOT/'tests'/'console.cjs')],input=json.dumps({'port':self.port}),
                         text=True,capture_output=True,timeout=12)
        self.assertEqual(p.returncode,0,p.stderr)

    def test_import_without_overwrite(self):
        old=Path(self.tmp.name)
        source=old/'results_final_lake.csv'
        source.write_text('candidate_domain,dns_status,final_risk\ncheck.test,ALIVE,MEDIUM\n')
        (old/'report_lake.txt').write_text('Old report')
        (old/'webapp.py').write_text('ignored')
        app.import_saved(old)
        source.write_text('overwritten later')
        app.import_saved(old)
        self.assertEqual(app.load_rows('lake')[0]['candidate_domain'],'check.test')
        self.assertFalse((Path(app.BASE)/'webapp.py').exists())
        self.assertIn('Old report',app.page_report('lake'))

    def test_extension_logic(self):
        if not shutil.which('node'):
            self.skipTest('Optional Node test')
        args=['node',str(ROOT/'tests'/'rules.cjs')]
        p=subprocess.run(args,input=json.dumps(dict(key=app.STORE.key(),port=self.feed,admin=self.port,token=app.CSRF)),
                         text=True,capture_output=True,timeout=12)
        self.assertEqual(p.returncode,0,p.stderr)

if __name__=='__main__':
    unittest.main()
