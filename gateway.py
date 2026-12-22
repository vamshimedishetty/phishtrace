"""Loopback-only peer API. The client credential never authorizes an admin action."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import threading
import time
from protection import DEMO, hostname
from resolver import Resolver
from learning import Learning


def body_json(handler, limit=4096):
    if handler.headers.get_content_type()!='application/json':
        raise ValueError('Use JSON.')
    n=int(handler.headers.get('Content-Length','0'))
    if not 0<n<=limit:
        raise ValueError('Invalid request length.')
    d=json.loads(handler.rfile.read(n).decode('utf8'))
    if not isinstance(d,dict):
        raise ValueError('Expected JSON object.')
    return d


class FeedHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self,data,code=200):
        out=json.dumps(data,separators=(',',':')).encode('utf8')
        self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Length',str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_POST(self):
        self.connection.settimeout(5)
        store=self.server.store
        cred=self.headers.get('Authorization','')
        if not cred.isascii() or not secrets.compare_digest(cred,'Bearer '+store.key()):
            return self.send_json({'error':'Pair again from Protection.'},401)
        try:
            data=body_json(self)
            if self.path=='/v1/sync':
                return self.send_json(store.sync(data.get('client'),data.get('revision'),data.get('kind')))
            if self.path=='/v1/report':
                if set(data)!={'host'}:
                    raise ValueError("Only a host name is accepted.")
                with self.server.lock:
                    now=time.monotonic()
                    self.server.reports=[t for t in self.server.reports if t>now-60]
                    if len(self.server.reports)>=30:
                        return self.send_json({'error':'Report rate limit reached.'},429)
                    self.server.reports.append(now)
                ident=store.report(data.get('host'),'Paired browser','Member requested review')
                return self.send_json({'id':ident})
            return self.send_json({'error':'Unknown endpoint.'},404)
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            self.send_json({'error':str(exc)[:100]},400)


class Hub:
    def __init__(self,store):
        self.store=store
        self.learning=Learning(store)
        self.feed=None
        self.dns=None
        self.errors=[]

    def start(self,feed_port=8091,dns_port=15353,interface='127.0.0.1/32',upstream=None):
        try:
            self.feed=ThreadingHTTPServer(('127.0.0.1',feed_port),FeedHandler)
            self.feed.store=self.store
            self.feed.lock=threading.Lock()
            self.feed.reports=[]
            threading.Thread(target=self.feed.serve_forever,args=(0.1,),daemon=True).start()
        except OSError as exc:
            self.errors.append(f'Client feed unavailable on port {feed_port}. {exc}')
        try:
            self.dns=Resolver(self.store,dns_port,interface,upstream)
        except (ValueError,OSError) as exc:
            self.errors.append(f'DNS unavailable. {exc}')
        self.learning.start(automatic=True)
        return self

    def view(self):
        return dict(self.store.view(),dns='%s:%s'%self.dns.address if self.dns else None,
                    last_query=self.dns.engine.last_query if self.dns else None,
                    upstream=bool(self.dns and self.dns.engine.upstream),
                    feed_port=self.feed.server_port if self.feed else None,errors=self.errors,
                    demo_host=DEMO, learning=self.learning.status())

    def action(self,d):
        task=d.get('task')
        if task=='pair':
            return {'key':self.store.key()}
        if task=='rotate':
            self.store.rotate()
        elif task=='report':
            self.store.report(d.get('host'))
        elif task=='decision':
            self.store.decide(d.get('host'),d.get('action'),d.get('id'))
        elif task=='label':
            self.store.label(d.get('host'),d.get('id'),d.get('label'))
            if d.get('label') != 'remove':
                self.learning.start(automatic=True)
        elif task=='compare':
            self.learning.start()
        elif task=='restore':
            self.learning.restore()
        elif task=='demo':
            self.store.demo(d.get('remove') is True)
        elif task=='probe':
            if not self.dns:
                raise ValueError("Local DNS is unavailable.")
            host=hostname(d.get('host',DEMO))
            before=self.store.dns_counts(host)
            result=self.dns.probe(host)
            counts=self.store.dns_counts(host)
            if result.startswith('REFUSED') and counts['host_hits']<=before['host_hits']:
                raise ValueError("DNS returned REFUSED but no new local refusal was recorded for " + host + ".")
            return dict(counts,host=host,result=result,previous=before['host_hits'])
        else:
            raise ValueError('Unknown command.')
        return {'ok':True}

    def close(self):
        if self.dns:
            self.dns.close()
        if self.feed:
            self.feed.shutdown()
            self.feed.server_close()
