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
from protection import Store, DEMO, DEMO_HOSTS, hostname, campaign_groups, message_fingerprint
from gateway import Hub
import resolver as dns

ROOT=Path(__file__).resolve().parents[1]

def request(port,path,data=None,headers=None,*,response_headers=None):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=6)
    try:
        hdr=dict(headers or {})
        if isinstance(data,dict):
            hdr['Content-Type']='application/json'
            data=json.dumps(data)
        conn.request('GET' if data is None else 'POST',path,data,hdr)
        r=conn.getresponse()
        if response_headers is not None:
            response_headers.update(r.getheaders())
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
        self.assertEqual(v['alerts'],3)
        self.assertEqual([c['risk'] for c in v['cases'] if c['demo']],['HIGH','MEDIUM','MEDIUM'])
        self.assertEqual(v['hosts'],['keep.test'])
        s.decide(DEMO,'confirm',s.detail(DEMO)['case']['id'])
        s.demo(remove=True)
        self.assertEqual(s.feed()['hosts'],['keep.test'])
        self.assertEqual(s.view()['campaigns'],[])
        self.assertEqual(s.view()['alerts'],0)
        self.assertEqual([c['host'] for c in s.view()['cases']],['keep.test'])

    def test_queue_opens_only_high_and_medium_and_preserves_decisions(self):
        s=self.store
        rows=[dict(candidate_domain=name+'.example',final_risk=risk,brand_owned=owned)
              for name,risk,owned in [('first','HIGH','no'),('second','MEDIUM','no'),
                  ('low','LOW','no'),('safe','SAFE - brand-owned','yes'),('watch','WATCH','no'),
                  ('owned','MEDIUM','yes'),('owned2','HIGH','yes')]]
        s.observe('brand.example',rows)
        s.observe('brand.example',rows)
        v=s.view()
        self.assertEqual(v['alerts'],2)
        self.assertEqual([(c['host'],c['risk'],c['status'],c['reports']) for c in v['cases']],
            [('first.example','HIGH','Review',1),('second.example','MEDIUM','Review',1)])
        self.assertEqual(s.feed(),dict(hosts=[],revision=0))
        self.assertFalse(s.record_dns_refusal('second.example'))
        high,medium=v['cases']
        self.assertIn('MEDIUM',medium['reason'])
        s.decide(high['host'],'dismiss',high['id'])
        s.decide(medium['host'],'confirm',medium['id'])
        s.observe('brand.example',rows)
        self.assertEqual(s.view()['alerts'],0)
        self.assertEqual(s.decision(high['host']),'Closed')
        self.assertEqual(s.feed(),dict(hosts=['second.example'],revision=1))
        self.assertEqual(s.detail(medium['host'])['at_open'][0]['final_risk'],'MEDIUM')

    def test_current_risk_tracks_rescans_and_keeps_initial_evidence(self):
        s=self.store
        host='several.example'
        def scan(brand,risk):
            s.observe(brand,[dict(candidate_domain=host,final_risk=risk,brand_owned='no')])
        scan('one.example','MEDIUM')
        scan('one.example','HIGH')
        scan('two.example','MEDIUM')
        view=s.view()
        self.assertEqual(len(view['cases']),1)
        self.assertEqual(view['cases'][0]['risk'],'HIGH')
        self.assertEqual(view['latest'][host]['brand'],'one.example')
        self.assertEqual(s.detail(host)['at_open'][0]['final_risk'],'MEDIUM')
        scan('one.example','LOW')
        self.assertEqual(s.view()['cases'][0]['risk'],'MEDIUM')
        s.report('manual.example')
        self.assertIsNone(next(c['risk'] for c in s.view()['cases'] if c['host']=='manual.example'))

    def test_upgrade_queues_saved_medium_results_once(self):
        s=self.store
        with s.db(True) as db:
            # Previous versions saved MEDIUM observations without opening a case.
            for host,brand,owned in [('sample.example','bank.example','no'),
                                     ('owned.example','bank.example','yes'),
                                     (DEMO_HOSTS[1],'riverbank.test','no')]:
                record=dict(brand=brand,candidate_domain=host,final_risk='MEDIUM',brand_owned=owned)
                db.execute('INSERT INTO observations VALUES(?,?,?)',(brand,host,json.dumps(record)))
        upgraded=Store(self.folder.name)
        self.assertEqual(upgraded.view()['alerts'],2)
        self.assertEqual(upgraded.feed(),dict(hosts=[],revision=0))
        self.assertEqual(upgraded.decision('owned.example'),'Unlisted')
        case=upgraded.detail('sample.example')['case']
        upgraded.decide(case['host'],'dismiss',case['id'])
        upgraded.demo(remove=True)
        reopened=Store(self.folder.name).view()
        self.assertEqual(reopened['alerts'],0)
        self.assertEqual([(c['host'],c['status'],c['reports']) for c in reopened['cases']],
                         [('sample.example','Closed',1)])

    def test_weak_evidence_ignored(self):
        both={'brand':'demo.test','dns_status':'ALIVE','ip':'192.0.2.7','registrar':'Registrar','created':'2026-04-18'}
        a=dict(both,candidate_domain='one.test')
        b=dict(both,candidate_domain='two.test')
        for override in (dict(registrar=''),dict(created=''),dict(brand='new.test'),dict(ip=''),dict(brand_owned='yes')):
            self.assertEqual(campaign_groups([a,dict(b,**override)]),[])

    def test_message_lure_campaign_grouping(self):
        s=self.store
        lure='URGENT: your bank account will be blocked. Verify KYC immediately and confirm password at {} amount 5000'
        self.assertIsNotNone(s.observe_message(lure.format('https://one-verify.test/login'),['one-verify.test'],70))
        self.assertEqual(s.view()['campaigns'],[])
        s.observe_message(lure.format('https://two-secure.test/update'),['two-secure.test'],65)
        groups=[g for g in s.view()['campaigns'] if g['kind']=='message']
        self.assertEqual(len(groups),1)
        self.assertEqual(groups[0]['domains'],['one-verify.test','two-secure.test'])
        self.assertIn('urgent',groups[0]['lure_words'])
        # Fingerprint is stable across domain/amount and stores no body.
        self.assertEqual(message_fingerprint(lure.format('https://x.test'))[0],
                         message_fingerprint(lure.format('https://y.test'))[0])
        with s.db() as db:
            stored=' '.join(str(tuple(r)) for r in db.execute('SELECT * FROM message_evidence'))
        self.assertNotIn('amount',stored)

    def test_genuine_and_different_lures_not_grouped(self):
        s=self.store
        genuine='Your account statement is ready in the official app. Never share your OTP.'
        self.assertIsNone(s.observe_message(genuine,['icicibank.com'],0))
        s.observe_message('URGENT bank account blocked verify KYC password confirm immediately',
                          ['a-verify.test'],70)
        s.observe_message('Congratulations winner claim your prize refund expire limited offer',
                          ['b-prize.test'],70)
        self.assertEqual([g for g in s.view()['campaigns'] if g['kind']=='message'],[])

    def test_dns_lab_interface_and_client_scope(self):
        self.assertEqual(str(dns.validate_interface('192.168.56.1/24').network),'192.168.56.0/24')
        self.assertTrue(dns.client_allowed('192.168.56.101',dns.validate_interface('192.168.56.1/24').network))
        self.assertFalse(dns.client_allowed('192.168.1.5',dns.validate_interface('192.168.56.1/24').network))
        self.assertFalse(dns.client_allowed('not-an-ip',dns.validate_interface('127.0.0.1/32').network))
        for bad in ('8.8.8.8/32','192.168.56.1/16','0.0.0.0/0'):
            with self.assertRaises(ValueError): dns.validate_interface(bad)

    def test_collective_client_states(self):
        s=self.store
        s.sync('a'*16,-1,'Browser'); s.sync('b'*16,-1,'Browser')
        case=s.report(DEMO); s.decide(DEMO,'confirm',case)
        s.sync('a'*16,1,'Browser')  # a acknowledges revision 1, b is stale
        states={c['client'][0]:c['state'] for c in s.view()['clients']}
        self.assertEqual(states,{'a':'synced','b':'pending'})
        s.decide(DEMO,'revoke',case)
        s.sync('a'*16,2,'Browser'); s.sync('b'*16,2,'Browser')
        self.assertTrue(all(c['state']=='synced' for c in s.view()['clients']))
        self.assertEqual(s.feed(),{'revision':2,'hosts':[]})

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

    def test_dns_refusals_count_exact_rule_only(self):
        host = 'rule.example'
        server = dns.Resolver(self.store, 0, upstream=('127.0.0.1', 1))
        self.addCleanup(server.close)
        self.store.decide(host, 'confirm', self.store.report(host))
        # A generic server refusal for an unsupported query is not a rule hit.
        self.assertEqual(dns.exchange(server.address, dns.request_for('other.example',255))[3]&15,5)
        self.assertEqual(self.store.view()['hits'],0)
        for total,kind in enumerate([255,1,28,65],1):
            reply=dns.exchange(server.address,dns.request_for(host.upper(),kind))
            self.assertEqual(reply[3]&15,5)
            self.assertEqual(self.store.view()['hits'],total)
        self.assertEqual(Store(self.folder.name).view()['cases'][0]['hits'],4)

    def test_upstream_refused_is_distinct_from_a_local_block(self):
        engine=dns.Filter(self.store,('127.0.0.1',1))
        def refused(addr,req,tcp):
            return req[:2]+b'\x81\x85'+req[4:]
        with patch('resolver.exchange',side_effect=refused) as forward:
            self.assertEqual(engine.answer(dns.request_for('other.example'))[3]&15,5)
            self.assertEqual(engine.last_query['outcome'],'REFUSED by upstream DNS')
            self.assertEqual(set(engine.last_query),{'stamp','outcome'})
            # A dashboard query stays local even if the rule has just been withdrawn.
            self.assertEqual(engine.answer(dns.request_for('other.example',recursive=False))[3]&15,2)
            self.assertEqual(forward.call_count,1)
        view=self.store.view()
        self.assertIsNone(view['last_refusal'])
        self.assertEqual(view['hits'],0)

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

    def test_tabs(self):
        for route in ('/','/run','/check','/watchlist','/message','/message?sample=phish','/protection'):
            code,html=request(self.port,route)
            self.assertEqual(code,200,route)
            for link in ['Home','Run a scan','Email &amp; SMS','Watchlist','Protection']:
                self.assertIn(link.encode(),html)
            self.assertIn(b'<a href="/check">Check a link</a>',html)
            if route == '/':
                self.assertIn(b'class="btn ghost" href="/check"',html)
        self.assertNotIn(app.STORE.key().encode(),html)
        self.assertNotIn(b'{{TOKEN}}',html)

    def test_standalone_link_form(self):
        code,html=request(self.port,'/check')
        self.assertEqual(code,200)
        self.assertIn(b'<form method="post" action="/check">',html)
        self.assertIn(b'name="url"',html)
        self.assertNotIn(b'name="sender"',html)
        self.assertNotIn(b'<h3>Link analysis</h3>',html)

    def test_single_links_in_both_forms(self):
        for link in ('bank.test','https://bank.test/verify?x=1&y=2'):
            api=json.loads(request(self.port,'/api/check?'+urlencode({'url':link}))[1])
            for path,body in (('/message',urlencode({'text':link})),
                              ('/check?'+urlencode({'url':link}),None),
                              ('/check',urlencode({'url':link}))):
                code,html=request(self.port,path,body)
                self.assertEqual(code,200)
                self.assertIn(b'action="/message"' if path=='/message' else b'action="/check"',html)
                self.assertIn(b'<h3>Link analysis</h3>',html)
                self.assertIn(app.esc(link).encode(),html)
                self.assertIn(f"{api['ml_percent']}%".encode(),html)
                self.assertIn(api['verdict'].encode(),html)
        self.assertIn(b'Links found (2)',request(self.port,'/message',
                      urlencode({'text':'See https://bank.test and https://bank2.test'}))[1])

    def test_local_form_submissions(self):
        for host in ('127.0.0.1','localhost'):
            address=f'{host}:{self.port}'
            headers={'Host':address,'Sec-Fetch-Site':'same-origin','Sec-Fetch-Mode':'navigate',
                     'Sec-Fetch-Dest':'document','Origin':'http://'+address}
            for form in ('/run','/check','/message'):
                response={}
                self.assertEqual(request(self.port,form,headers={'Host':address},response_headers=response)[0],200)
                self.assertEqual(response['Referrer-Policy'],'same-origin')
            self.assertEqual(request(self.port,'/message','text=bank.test',headers)[0],200)
            self.assertEqual(request(self.port,'/check','url=bank.test',headers)[0],200)
            with patch.object(app.Handler,'_start_scan',lambda handler,brand:handler._send(brand)):
                self.assertEqual(request(self.port,'/run','brand=bank.test',headers),(200,b'bank.test'))
            for origin in ('null','https://wrong.test'):
                self.assertEqual(request(self.port,'/message','text=hello',{**headers,'Origin':origin})[0],403)

    def test_top_level_navigation(self):
        for site in ('cross-site','same-site'):
            nav={'Sec-Fetch-Site':site,'Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document'}
            for page in ('/','/protection','/check','/message'):
                self.assertEqual(request(self.port,page,headers=nav)[0],200)
            for path in ('/api/check?domain=bank.test','/api/protection','/api/hosts','/download','/status'):
                self.assertEqual(request(self.port,path,headers=nav)[0],403)
            for extra in ({'Host':'wrong.test'},{'Origin':'https://wrong.test'},
                          {'Sec-Fetch-Dest':'iframe'},{'Sec-Fetch-Mode':'cors'}):
                self.assertEqual(request(self.port,'/protection',headers={**nav,**extra})[0],403)
            self.assertEqual(request(self.port,'/run','brand=bank.test',nav)[0],403)
            self.assertEqual(request(self.port,'/api/protection',{'task':'demo'},
                                     {**nav,'X-PhishTrace':app.CSRF})[0],403)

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

    def test_learning_is_local_only(self):
        host='reviewed.offline'
        self.action(task='report',host=host)
        n=app.STORE.detail(host)['case']['id']
        self.action(task='decision',host=host,id=n,action='confirm')
        label=dict(task='label',host=host,id=n,label='phishing')
        self.assertEqual(request(self.port,'/api/protection',label)[0],403)
        self.assertEqual(request(self.feed,'/api/protection',label,self.key)[0],404)
        self.assertEqual(app.HUB.learning.status()['verified'],0)
        self.action(**label)
        info=json.loads(request(self.port,'/api/protection')[1])
        self.assertEqual(info['learning']['phishing'],1)
        feed=json.loads(request(self.feed,'/v1/sync',{'client':'9'*16,'kind':'Browser','revision':-1},self.key)[1])
        self.assertEqual(set(feed),{'revision','hosts'})
        self.action(task='decision',host=host,id=n,action='revoke')
        self.assertEqual(app.HUB.learning.status()['verified'],0)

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
        self.assertIn(b'Blocked by confirmed rule',request(self.port,'/check',urlencode({'url':DEMO}))[1])
        message=request(self.port,'/message',urlencode({'text':'Go to https://'+DEMO+'/'}))[1]
        self.assertIn(b'Confirmed block',message)
        self.assertIn(b'Confirmed by reviewer',request(self.port,'/api/evidence?host='+DEMO)[1])
        self.action(task='decision',action='revoke',id=n,host=DEMO)
        self.assertIn('Allowed',self.action(task='probe')['result'])
        self.assertEqual(sync('b',1),dict(revision=2,hosts=[]))

    def test_external_dns_updates_dashboard_without_a_probe(self):
        host='reviewed.example'
        self.action(task='report',host=host)
        self.action(task='decision',action='confirm',host=host,id=app.STORE.detail(host)['case']['id'])
        def dashboard():
            return json.loads(request(self.port,'/api/protection')[1])
        self.assertIsNone(dashboard()['last_query'])
        # Send an external UDP A lookup with an EDNS OPT record and client cookie.
        base=dns.request_for(host)
        option=b'\x00\x0a\x00\x08abcdefgh'
        opt=b'\0\x00\x29\x04\xd0'+bytes(4)+len(option).to_bytes(2,'big')+option
        query=base[:10]+b'\0\1'+base[12:]+opt
        for n,q in enumerate((query,base),1):
            response=dns.exchange(app.HUB.dns.address,q)
            self.assertEqual(response[:2],q[:2])
            self.assertEqual(response[3]&15,5)
            view=dashboard()
            self.assertEqual(view['last_query']['outcome'],'REFUSED by PhishTrace')
            self.assertEqual(view['last_refusal']['host'],host)
            self.assertEqual((view['hits'],view['cases'][0]['hits']),(n,n))

    def test_probe_returns_committed_totals_for_the_requested_host(self):
        selected='reviewed.example'
        self.action(task='demo')
        for host in (DEMO, selected):
            self.action(task='report',host=host)
            self.action(task='decision',action='confirm',host=host,id=app.STORE.detail(host)['case']['id'])
        self.assertEqual(app.STORE.view()['hits'],0)
        def check(host,case_total,all_total):
            result=self.action(task='probe', **({} if host==DEMO else {'host':host}))
            self.assertEqual(result['host'],host)
            self.assertEqual(result['result'],'REFUSED · blocked')
            self.assertEqual((result['host_hits'],result['hits']),(case_total,all_total))
            view=json.loads(request(self.port,'/api/protection')[1])
            self.assertEqual(view['hits'],all_total)
            self.assertEqual(next(c['hits'] for c in view['cases'] if c['host']==host),case_total)
        check(DEMO,1,1)
        check(selected,1,2)
        check(selected,2,3)
        self.action(task='demo',remove=True)
        check(selected,3,3)
        headers={'X-PhishTrace':app.CSRF}
        for host in ('unknown.example','https://reviewed.example',''):
            self.assertEqual(request(self.port,'/api/protection',{'task':'probe','host':host},headers)[0],400)
        self.assertEqual(app.STORE.view()['hits'],3)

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
