"""Small, non-caching DNS proxy for an isolated lab. Standard A/AAAA and other IN lookups."""
import ipaddress
import secrets
import socket
import socketserver
import struct
import threading
import time
from protection import DEMO, DEMO_HOSTS, hostname

H = struct.Struct('!6H')


def question(data):
    if len(data)<17 or H.unpack_from(data)[2]!=1:
        raise ValueError("Expected one question.")
    parts=[]
    i=12
    while True:
        if i>=len(data) or i>266:
            raise ValueError("Invalid DNS name.")
        n=data[i]
        i+=1
        if not n:
            break
        if n>63 or i+n>len(data) or b'.' in data[i:i+n]:
            raise ValueError("Invalid DNS label.")
        parts.append(data[i:i+n].decode('ascii').lower())
        i+=n
    if i+4>len(data):
        raise ValueError("Short DNS message.")
    typ,cls=struct.unpack_from('!HH',data,i)
    return '.'.join(parts),typ,cls,i+4


def request_for(host, typ=1, *, recursive=True):
    return (H.pack(secrets.randbelow(65536),256 if recursive else 0,1,0,0,0)
            +b''.join(bytes([len(x)])+x.encode('ascii') for x in host.split('.'))
            +b'\0'+struct.pack('!HH',typ,1))


def read_exact(sock,n):
    buf=bytearray()
    while len(buf)<n:
        frag=sock.recv(n-len(buf))
        if not frag:
            raise OSError("Incomplete TCP frame.")
        buf.extend(frag)
    return bytes(buf)


def exchange(addr,req,tcp=False):
    family=socket.AF_INET6 if ':' in addr[0] else socket.AF_INET
    with socket.socket(family,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(2.5)
        s.connect(addr)
        if tcp:
            s.sendall(struct.pack('!H',len(req))+req)
            return read_exact(s,struct.unpack('!H',read_exact(s,2))[0])
        s.send(req)
        return s.recv(65535)


def system_upstream():
    try:
        with open('/etc/resolv.conf',encoding='ascii',errors='ignore') as f:
            for line in f:
                fields=line.split()
                if len(fields)>1 and fields[0]=='nameserver':
                    return (str(ipaddress.ip_address(fields[1])),53)
    except (OSError,ValueError):
        pass
    return None


def validate_interface(interface):
    """Return the lab network, rejecting public or over-wide DNS interfaces."""
    net = ipaddress.IPv4Interface(interface)
    if not net.ip.is_loopback and not any(net.network.subnet_of(ipaddress.ip_network(n))
        for n in ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16']):
        raise ValueError('Choose a loopback or private IPv4 interface.')
    if net.network.prefixlen < 24:
        raise ValueError('Limit the DNS lab to one /24 or smaller.')
    return net


def client_allowed(address, allowed):
    """Only clients inside the authorised lab subnet may use the resolver."""
    try:
        return ipaddress.ip_address(address) in allowed
    except ValueError:
        return False


class Filter:
    def __init__(self,store,upstream):
        self.store,self.upstream=store,upstream
        self.last_query=None

    def _observed(self, response, outcome):
        # Only a time and outcome are kept in memory for general DNS traffic.
        self.last_query=dict(stamp=time.time(),outcome=outcome)
        return response

    def answer(self,pkt,tcp=False):
        if len(pkt)<12 or pkt[2]&128:
            return b''
        tx,flags,qd,an,ns,ar=H.unpack_from(pkt)
        base=0x8080|(flags&0x0100)
        try:
            if flags&0x7800 or an or ns or ar>1:
                raise ValueError()
            host,typ,cls,end=question(pkt)
            # A client may include one EDNS OPT record.
            if ar==1:
                if pkt[end:end+3]!=b'\0\0)' or len(pkt)<end+11 or end+11+int.from_bytes(pkt[end+9:end+11],'big')!=len(pkt):
                    raise ValueError()
            elif end!=len(pkt):
                raise ValueError()
        except ValueError:
            return self._observed(H.pack(tx,base|1,0,0,0,0),'Malformed DNS query')
        def reply(code,outcome,answer=b''):
            response=H.pack(tx,base|code,1,int(bool(answer)),0,0)+pkt[12:end]+answer
            return self._observed(response,outcome)
        if cls!=1:
            return reply(5,'Unsupported DNS class')
        if self.store.record_dns_refusal(host):
            return reply(5,'REFUSED by PhishTrace')
        if typ in (251,252,255):
            return reply(5,'Unsupported DNS query type')
        if host in DEMO_HOSTS:
            if typ!=1:
                return reply(0,'Demo allowed')
            return reply(0,'Demo allowed',b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+socket.inet_aton('192.0.2.25'))
        if host.endswith('.test') or host=='test':
            return reply(3,'Unknown test name')
        # Dashboard tests must stay local even if a rule is revoked in flight.
        if not flags & 0x0100 or not self.upstream:
            return reply(2,'No local answer')
        try:
            upstream_id=secrets.token_bytes(2)
            response=exchange(self.upstream,upstream_id+pkt[2:],tcp)
            if (len(response)<12 or response[:2]!=upstream_id or not response[2]&128
                    or question(response)[:3]!=(host,typ,cls)):
                return reply(2,'Invalid upstream response')
            outcome='REFUSED by upstream DNS' if response[3]&15==5 else 'Answered by upstream DNS'
            return self._observed(pkt[:2]+response[2:],outcome)
        except (OSError,ValueError,struct.error):
            return reply(2,'Upstream DNS error')


class _Request(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            if isinstance(self.request, tuple):
                pkt,sock=self.request
                answer=self.server.engine.answer(pkt)
                if answer:
                    sock.sendto(answer,self.client_address)
            else:
                self.request.settimeout(3)
                for _ in range(16):
                    length=struct.unpack('!H',read_exact(self.request,2))[0]
                    if length>8192:
                        break
                    answer=self.server.engine.answer(read_exact(self.request,length),True)
                    if not answer:
                        break
                    self.request.sendall(struct.pack('!H',len(answer))+answer)
        except (OSError, ValueError, struct.error):
            pass


class Limited(socketserver.ThreadingMixIn):
    daemon_threads=True
    limit=threading.BoundedSemaphore(48)
    def verify_request(self,request,addr):
        return client_allowed(addr[0], self.allowed)

    def process_request(self,request,address):
        if not self.limit.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request,address)

    def process_request_thread(self,*args):
        try:
            super().process_request_thread(*args)
        finally:
            self.limit.release()


class UDP(Limited,socketserver.UDPServer):
    pass


class TCP(Limited,socketserver.TCPServer):
    allow_reuse_address=True


class Resolver:
    def __init__(self,store,port=15353,interface='127.0.0.1/32',upstream=None):
        net=validate_interface(interface)
        host=str(net.ip)
        upstream=upstream or system_upstream()
        if upstream==(host,port):
            raise ValueError('The DNS proxy cannot forward back to itself.')
        self.engine=Filter(store,upstream)
        self.udp=UDP((host,port),_Request)
        self.address=self.udp.server_address
        try:
            self.tcp=TCP(self.address,_Request)
        except BaseException:
            self.udp.server_close()
            raise
        for server in (self.tcp,self.udp):
            server.engine=self.engine
            server.allowed=net.network
            threading.Thread(target=server.serve_forever, args=(0.1,),daemon=True).start()

    def probe(self, host=DEMO):
        host=hostname(host)
        if host!=DEMO and not self.engine.store.blocked(host):
            raise ValueError("Select a currently blocked host to test its DNS rule.")
        query=request_for(host,recursive=False)
        # Probe over TCP first: some VM networks deliver loopback UDP but drop
        # the reply, and a UDP-then-TCP retry would count one probe twice.
        # Real DNS clients still query over UDP; dig can prove that path.
        try:
            res=exchange(self.address,query,tcp=True)
        except (TimeoutError, OSError):
            res=exchange(self.address,query)
        if res[:2]!=query[:2] or question(res)[:3]!=(host,1,1):
            raise ValueError('Unexpected DNS reply.')
        flags=H.unpack_from(res)[1]
        if flags & 15 == 5:
            return 'REFUSED · blocked'
        if host == DEMO and flags & 15 == 0:
            return 'Allowed · 192.0.2.25'
        return 'DNS test failed. Refresh the case and check the rule.'

    def close(self):
        for server in (self.tcp,self.udp):
            server.shutdown()
            server.server_close()
