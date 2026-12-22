"""Shared incident queue, auditable decisions, campaign evidence and versioned block feed."""
from collections import defaultdict
from contextlib import contextmanager
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import sqlite3
import time

DEMO = "verify.riverbank.test"
DEMO_HOSTS = (DEMO, "login.riverbank.test", "help.riverbank.test")
DEMO_BRAND = "riverbank.test"
MAX_RULES = 500
MAX_REVIEW = 3000
QUEUE_RISKS = ('HIGH', 'MEDIUM')
RISK_ORDER = {risk: i for i, risk in enumerate((*QUEUE_RISKS, 'LOW', 'WATCH', 'SAFE - brand-owned'))}
STATUS_ORDER = {'Review': 0, 'Contained': 1, 'Closed': 2}
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
LURE_WORDS = ('urgent','immediately','blocked','suspended','verify','verification',
              'kyc','otp','password','login','account','bank','refund','prize',
              'winner','claim','expire','expires','limited','confirm','update',
              'secure','alert','warning','action','required','deactivated')
_MESSAGE_STOP = {'dear','customer','user','valued','the','a','an','your','you','to',
                 'for','of','on','in','is','are','will','be','please','click',
                 'link','visit','go','at','this','that','with','and','or','now'}


def hostname(value):
    if not isinstance(value, str):
        raise ValueError("Enter a host name.")
    value = value.strip().lower().removesuffix('.')
    if not value or len(value) > 253 or any(c in value for c in '/:@?#\\'):
        raise ValueError("Enter just the domain, without a path, port or login.")
    value = value.encode("idna").decode('ascii').lower()
    parts = value.split('.')
    if (len(parts) < 2 or len(value) > 253 or not all(LABEL.fullmatch(p) for p in parts)
            or parts[-1].isdigit() or parts[-1] in ('local','localhost','internal','home','arpa')):
        raise ValueError("Use a valid public host name or a reserved .test name.")
    return value


def clean_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ''


def risk_priority(risk):
    return RISK_ORDER.get(risk, len(RISK_ORDER))


def strongest_by_host(observations):
    """Keep the risk and the supporting details from the same brand's latest scan."""
    evidence = {}
    for item in observations:
        host = item['candidate_domain']
        previous = evidence.get(host)
        if previous is None or risk_priority(item.get('final_risk')) < risk_priority(previous.get('final_risk')):
            evidence[host] = item
    return evidence


def can_label(host):
    """Reserved demonstration names must never become training examples."""
    return not (host.endswith(('.test', '.invalid', '.example', '.onion'))
                or any(host == domain or host.endswith('.' + domain)
                       for domain in ('example.org', 'example.net', 'example.com')))


def message_fingerprint(text):
    """Privacy-safe lure fingerprint: hash of normalised template words only.

    URLs, e-mail addresses, numbers and greeting/stop words are removed, so the
    same lure sent with a different domain or amount hashes identically. The
    full message is never stored. Returns (fingerprint, lure_words) or None.
    """
    if not isinstance(text, str):
        return None
    cleaned = re.sub(r'https?://\S+|www\.\S+|\S+@\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b',
                     ' ', text.lower())
    cleaned = re.sub(r'\d+', ' ', cleaned)
    tokens = [t for t in re.findall(r'[a-z]+', cleaned) if t not in _MESSAGE_STOP]
    if len(tokens) < 4:
        return None
    lure = sorted({t for t in tokens if t in LURE_WORDS})
    digest = hashlib.sha256(' '.join(tokens).encode()).hexdigest()
    return digest, lure


def campaign_groups(rows):
    """Do not join on shared hosting, a registrar or brand similarity alone."""
    by_ip = defaultdict(list)
    for row in rows:
        ip = clean_ip(row.get('ip', ''))
        if ip and row.get('brand_owned') != 'yes' and row.get('dns_status') == 'ALIVE':
            by_ip[(row['brand'], ip)].append(row)
    groups = []
    for (brand, ip), values in sorted(by_ip.items()):
        # Keep pairwise evidence. Do not infer A and C are related just because both
        # have different matches to B, particularly on generic shared hosting.
        seen = defaultdict(set)
        for row in values:
            try:
                date = dt.date.fromisoformat(row['created'])
            except (KeyError, ValueError, TypeError):
                continue
            reg = str(row.get('registrar') or '').casefold().strip()
            if reg in ('unknown','redacted','n/a','none','-',''):
                continue
            seen[(date.isoformat(), reg)].add(row['candidate_domain'])
        for (day, reg), domains in sorted(seen.items()):
            if len(domains) < 2:
                continue
            groups.append(dict(brand=brand, domains=sorted(domains), ip=ip,
                               registrar=reg, day=day, kind='infrastructure',
                               lure_words=[],
                               reason='Shared brand, IP, registrar and registration date',
                               group=hashlib.sha256(json.dumps([brand,ip,reg,day]).encode()).hexdigest()[:8]))
    return groups


class Store:
    def __init__(self, folder):
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = folder / "protection.sqlite3"
        with self.db(True) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS cases(
                  id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT UNIQUE, status TEXT, src TEXT,
                  reason TEXT, created INTEGER, updated INTEGER, reports INTEGER, demo INTEGER);
                CREATE TABLE IF NOT EXISTS events(
                  id INTEGER PRIMARY KEY, stamp INTEGER, host TEXT, action TEXT, detail TEXT);
                CREATE TABLE IF NOT EXISTS observations(
                  brand TEXT, host TEXT, record TEXT, PRIMARY KEY(brand,host));
                CREATE TABLE IF NOT EXISTS initial_evidence(
                  host TEXT PRIMARY KEY, record TEXT);
                CREATE TABLE IF NOT EXISTS peers(
                  client TEXT PRIMARY KEY, stamp INTEGER, revision INTEGER, kind TEXT);
                CREATE TABLE IF NOT EXISTS hits(
                  host TEXT PRIMARY KEY, amount INTEGER, stamp INTEGER);
                CREATE TABLE IF NOT EXISTS alerts(
                  host TEXT PRIMARY KEY, stamp INTEGER, reason TEXT);
                CREATE TABLE IF NOT EXISTS message_evidence(
                  host TEXT, fingerprint TEXT, lure TEXT, stamp INTEGER, points INTEGER,
                  PRIMARY KEY(host,fingerprint));
                CREATE TABLE IF NOT EXISTS ml_labels(
                  host TEXT PRIMARY KEY, label INTEGER NOT NULL CHECK(label IN (0,1)),
                  compared INTEGER DEFAULT 0, applied INTEGER DEFAULT 0);
            """)
            for k,v in [('revision','0'),('pair',secrets.token_urlsafe(32)),
                        ('ml_version',''), ('ml_last','{}')]:
                db.execute("INSERT OR IGNORE INTO meta VALUES(?,?)",(k,v))
            self._queue_saved_findings(db)

    @contextmanager
    def db(self, write=False):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        try:
            if write:
                db.execute("BEGIN IMMEDIATE")
            else:
                db.execute("BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _value(db, key):
        return db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()[0]

    def key(self):
        with self.db() as db:
            return self._value(db,'pair')

    def rotate(self):
        with self.db(True) as db:
            db.execute("UPDATE meta SET v=? WHERE k='pair'",(secrets.token_urlsafe(32),))
            db.execute("DELETE FROM peers")
            self._log(db,'local','Key changed','Previous pairing key revoked. Pair clients again.')

    @staticmethod
    def _log(db,host,action,detail):
        db.execute("INSERT INTO events(stamp,host,action,detail) VALUES(?,?,?,?)",
                   (int(time.time()),host,action,detail))

    @staticmethod
    def _bump(db):
        db.execute("UPDATE meta SET v=CAST(v AS INTEGER)+1 WHERE k='revision'")

    def _report(self,db,host,source,reason,demo=False):
        now = int(time.time())
        case = db.execute("SELECT * FROM cases WHERE host=?",(host,)).fetchone()
        if case:
            if source in ('Automatic scan','Demo'):
                return case['id']
            db.execute("UPDATE cases SET reports=reports+1,updated=? WHERE host=?", (now,host))
            self._log(db,host,'Report added',source+' · '+reason+' · decision unchanged')
            return case['id']
        count = db.execute("SELECT count(*) FROM cases WHERE status='Review'").fetchone()[0]
        if count >= MAX_REVIEW:
            raise ValueError("Review queue full. Close old cases first.")
        cur = db.execute("""INSERT INTO cases(host,status,src,reason,created,updated,reports,demo)
                          VALUES(?,'Review',?,?,?,?,1,?)""", (host,source,reason,now,now,int(demo)))
        db.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?)",(host,now,reason))
        data = [json.loads(r[0]) for r in db.execute(
            "SELECT record FROM observations WHERE host=?", (host,))]
        db.execute("INSERT OR REPLACE INTO initial_evidence VALUES(?,?)",(host,json.dumps(data)))
        self._log(db,host,'Case opened',source+' · '+reason)
        return cur.lastrowid

    def report(self,host,source='Local report',reason='Requested manual review'):
        host = hostname(host)
        with self.db(True) as db:
            return self._report(db,host,source,reason)

    def decide(self, host, action, expected):
        host = hostname(host)
        actions = {'confirm':('Review','Contained','Confirmed by reviewer. Exact host published.'),
                   'dismiss':('Review','Closed','Reviewer dismissed the report.'),
                   'revoke':('Contained','Closed','Rule withdrawn. Replace any exported hosts files.'),
                   'reopen':('Closed','Review','Returned to review. No rule published.')}
        if action not in actions:
            raise ValueError("Unknown decision.")
        before,after,detail = actions[action]
        with self.db(True) as db:
            case = db.execute("SELECT * FROM cases WHERE host=?", (host,)).fetchone()
            if not case or case['status'] != before or expected != case['id']:
                raise ValueError("Case changed. Refresh the queue and review again.")
            if after == 'Contained':
                n = db.execute("SELECT count(*) FROM cases WHERE status='Contained'").fetchone()[0]
                if n >= MAX_RULES:
                    raise ValueError("Local extension limit reached. Review existing rules.")
            if 'Contained' in (before,after):
                self._bump(db)
            if after == 'Review':
                db.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?)",(host,int(time.time()),detail))
            else:
                db.execute("DELETE FROM alerts WHERE host=?",(host,))
            self._forget_label(db, host)
            db.execute("UPDATE cases SET status=?,updated=? WHERE host=?",(after,int(time.time()),host))
            self._log(db,host,after,detail)

    def restore_model(self, db):
        db.execute("UPDATE meta SET v='' WHERE k='ml_version'")
        db.execute("UPDATE ml_labels SET applied=0")
        self._log(db, 'local', 'Original model restored', 'Using phishtrace_model.pkl.')

    def _forget_label(self, db, host):
        row = db.execute("SELECT applied FROM ml_labels WHERE host=?", (host,)).fetchone()
        if row:
            db.execute("DELETE FROM ml_labels WHERE host=?", (host,))
            self._log(db, host, 'ML label removed', 'Excluded from future training.')
            if row['applied']:
                self.restore_model(db)
                db.execute("UPDATE ml_labels SET compared=0")

    def label(self, host, expected, verdict):
        """Only an explicit local verification can add one label per resolved case."""
        host = hostname(host)
        with self.db(True) as db:
            case = db.execute("SELECT * FROM cases WHERE host=?", (host,)).fetchone()
            if not case or case['id'] != expected or case['demo'] or not can_label(host):
                raise ValueError("Choose a real, reviewed case. Demo hosts are excluded.")
            if verdict == 'remove':
                self._forget_label(db, host)
                return
            if verdict != {'Contained':'phishing','Closed':'genuine'}.get(case['status']) or not verdict:
                raise ValueError("Verify a confirmed block as phishing or a closed case as genuine.")
            added = db.execute("INSERT OR IGNORE INTO ml_labels(host,label) VALUES(?,?)",
                               (host, int(verdict == 'phishing')))
            if added.rowcount:
                self._log(db, host, 'Verified for ML', 'Reviewer verified as ' + verdict + '.')

    def decision(self,host):
        try:
            host = hostname(host)
        except (ValueError,UnicodeError):
            return 'Unlisted'
        with self.db() as db:
            r=db.execute("SELECT status FROM cases WHERE host=?", (host,)).fetchone()
            return r[0] if r else 'Unlisted'

    def blocked(self,host):
        return self.decision(host)=='Contained'

    def record_dns_refusal(self, host):
        """Only refuse under a local rule if the same transaction records the hit."""
        try:
            host = hostname(host)
        except ValueError:
            return False
        with self.db(True) as db:
            result = db.execute("""
                INSERT INTO hits(host,amount,stamp)
                SELECT host,1,? FROM cases WHERE host=? AND status='Contained'
                ON CONFLICT(host) DO UPDATE SET amount=hits.amount+1,stamp=excluded.stamp
            """, (time.time(), host))
            return result.rowcount == 1

    def dns_counts(self, host):
        with self.db() as db:
            return dict(db.execute("""
                SELECT coalesce(sum(amount),0) AS hits,
                       coalesce(sum(CASE WHEN host=? THEN amount END),0) AS host_hits
                FROM hits
            """, (host,)).fetchone())

    def _feed(self,db):
        return {'revision':int(self._value(db,'revision')),
                'hosts':[r[0] for r in db.execute(
                    "SELECT host FROM cases WHERE status='Contained' ORDER BY host")]}

    def feed(self):
        with self.db() as db:
            return self._feed(db)

    def sync(self, client, version, kind):
        if not isinstance(client,str) or not re.fullmatch(r'[a-f0-9]{16,32}',client):
            raise ValueError('Invalid installation ID.')
        if type(version) is not int or version < -1 or kind not in ('Browser','DNS'):
            raise ValueError('Invalid status.')
        with self.db(True) as db:
            feed = self._feed(db)
            if version > feed['revision']:
                version = -1
            db.execute("INSERT OR REPLACE INTO peers VALUES(?,?,?,?)",
                       (client,int(time.time()),version,kind))
            db.execute("DELETE FROM peers WHERE stamp<?",(int(time.time())-86400*7,))
            return feed

    def _queue_finding(self, db, item, demo=False):
        risk = item.get('final_risk')
        owned = str(item.get('brand_owned', '')).strip().lower() in ('yes', 'true', '1')
        if risk in QUEUE_RISKS and not owned:
            return self._report(db, item['candidate_domain'], 'Demo' if demo else 'Automatic scan',
                                f"{risk} scan result for {item['brand']} · evidence needs review", demo)

    def _queue_saved_findings(self, db):
        """Include previously saved MEDIUM findings, even without a source CSV."""
        slots = MAX_REVIEW - db.execute("SELECT count(*) FROM cases WHERE status='Review'").fetchone()[0]
        pending = db.execute("""SELECT o.record FROM observations o
            WHERE NOT EXISTS (SELECT 1 FROM cases c WHERE c.host=o.host)
            ORDER BY o.brand,o.host""")
        candidates = (json.loads(row['record']) for row in pending)
        for host, item in strongest_by_host(candidates).items():
            if slots <= 0:
                break
            demo = item['brand'] == DEMO_BRAND and host in DEMO_HOSTS
            if self._queue_finding(db, item, demo):
                slots -= 1

    def _observe(self, db, brand, rows, demo=False):
        db.execute("DELETE FROM observations WHERE brand=?", (brand,))
        for r in rows:
            try:
                host=hostname(r['candidate_domain'])
            except (KeyError,ValueError):
                continue
            item = {k:str(r.get(k) if r.get(k) is not None else '')[:150] for k in
                    ('trick','ip','created','registrar','brand_owned','dns_status',
                     'final_risk','abuse_email','ml_prob','distance')}
            item.update(brand=brand,candidate_domain=host)
            db.execute("INSERT OR REPLACE INTO observations VALUES(?,?,?)",
                       (brand,host,json.dumps(item)))
            self._queue_finding(db,item,demo)

    def observe(self, brand, rows):
        with self.db(True) as db:
            self._observe(db,hostname(brand),rows)

    def demo(self,remove=False):
        with self.db(True) as db:
            if remove:
                changed=db.execute("SELECT 1 FROM cases WHERE demo=1 AND status='Contained'").fetchone()
                db.execute('DELETE FROM message_evidence WHERE host IN (SELECT host FROM cases WHERE demo=1)')
                for name in ('hits','alerts','events','initial_evidence'):
                    db.execute('DELETE FROM '+name+' WHERE host IN (SELECT host FROM cases WHERE demo=1)')
                db.execute("DELETE FROM cases WHERE demo=1")
                db.execute("DELETE FROM observations WHERE brand=?", (DEMO_BRAND,))
                if changed:
                    self._bump(db)
                return
            rows=[]
            for i,h in enumerate(DEMO_HOSTS):
                rows.append(dict(candidate_domain=h,ip='192.0.2.25',registrar='Demo Registrar',
                                 created='2026-01-12' if i!=2 else '2023-07-01',
                                 brand_owned='no',dns_status='ALIVE',final_risk='HIGH' if i==0 else 'MEDIUM',
                                 trick='Synthetic banking message',abuse_email='',distance=''))
            self._observe(db,DEMO_BRAND,rows,True)

    def observe_message(self, text, hosts, points):
        """Record only a lure fingerprint for suspicious messages (points>=30).

        Genuine/low-scoring messages are not recorded, so they cannot form a
        campaign group. No message body, sender or path is stored.
        """
        if not isinstance(points, (int, float)) or points < 30:
            return None
        found = message_fingerprint(text)
        if not found:
            return None
        fingerprint, lure = found
        recorded = []
        with self.db(True) as db:
            for value in hosts or []:
                try:
                    host = hostname(value)
                except (ValueError, UnicodeError):
                    continue
                db.execute("INSERT OR REPLACE INTO message_evidence VALUES(?,?,?,?,?)",
                           (host, fingerprint, ','.join(lure), int(time.time()), int(points)))
                recorded.append(host)
        return fingerprint if recorded else None

    def _message_campaigns(self, db):
        groups = []
        rows = db.execute("""SELECT fingerprint, lure,
            group_concat(DISTINCT host) AS hosts FROM message_evidence
            GROUP BY fingerprint HAVING count(DISTINCT host) >= 2
            ORDER BY fingerprint""")
        for row in rows:
            lure = [w for w in (row['lure'] or '').split(',') if w]
            groups.append(dict(
                brand='Message lure', domains=sorted(row['hosts'].split(',')),
                ip='', registrar='', day='', kind='message', lure_words=lure,
                reason='Similar lure message template'
                       + (': ' + ', '.join(lure) if lure else ''),
                group=row['fingerprint'][:8]))
        return groups

    def detail(self,host):
        host=hostname(host)
        with self.db() as db:
            case=db.execute("SELECT * FROM cases WHERE host=?",(host,)).fetchone()
            if not case:
                raise ValueError('No case found.')
            before=db.execute("SELECT record FROM initial_evidence WHERE host=?",(host,)).fetchone()
            return {'case':dict(case),'at_open':json.loads(before[0]) if before else [],'observations':[json.loads(row[0]) for row in db.execute(
                "SELECT record FROM observations WHERE host=?", (host,))],
                'history':[dict(r) for r in db.execute(
                    "SELECT stamp,action,detail FROM events WHERE host=? ORDER BY id",(host,))]}

    def view(self):
        with self.db() as db:
            runs = [json.loads(r[0]) for r in db.execute("SELECT record FROM observations ORDER BY brand,host")]
            evidence = strongest_by_host(runs)
            cases = []
            for row in db.execute("""
                    SELECT c.*,coalesce(h.amount,0) AS hits,m.label AS ml_label FROM cases c
                    LEFT JOIN hits h USING(host) LEFT JOIN ml_labels m USING(host)
                    ORDER BY c.updated DESC,c.id DESC"""):
                host = row['host']
                cases.append(dict(row, risk=evidence.get(host, {}).get('final_risk') or None,
                                  trainable=not row['demo'] and can_label(host)))
            cases.sort(key=lambda c: (STATUS_ORDER[c['status']],
                                      risk_priority(c['risk']) if c['status']=='Review' else 0))
            last=db.execute("SELECT host,stamp FROM hits ORDER BY stamp DESC LIMIT 1").fetchone()
            return dict(self._feed(db),latest=evidence,cases=cases,
                alerts=db.execute("SELECT count(*) FROM alerts").fetchone()[0],
                campaigns=campaign_groups(runs)+self._message_campaigns(db),
                demo=any(r['brand']==DEMO_BRAND for r in runs),
                events=[dict(r) for r in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 80")],
                clients=[dict(r, state=('offline' if int(time.time())-r['stamp']>150
                                         else 'synced' if r['revision']==self._feed(db)['revision']
                                         else 'pending'))
                         for r in db.execute("SELECT * FROM peers ORDER BY stamp DESC")],
                hits=db.execute("SELECT coalesce(sum(amount),0) FROM hits").fetchone()[0],
                last_refusal=dict(last) if last else None,
                now=int(time.time()))

    def hosts_text(self, only=None):
        snapshot=self.feed()
        hosts = snapshot['hosts']
        if only is not None:
            hosts = [h for h in hosts if h in only]
        return ('# PhishTrace reviewed exact hosts / revision '+str(snapshot['revision'])+
                '\n# Static export. Replace after every change.\n'+
                ''.join('0.0.0.0 '+h+'\n:: '+h+'\n' for h in hosts))
