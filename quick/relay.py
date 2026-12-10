#!/usr/bin/env python3
"""Bounded anonymous HTTP quick-tunnel prototype; hard-coded loopback HTTP only."""
import argparse
import base64
import collections
import contextlib
import dataclasses
import hashlib
import hmac
import http.server
import json
import re
import secrets
import sqlite3
import threading
import time
import websocket_mode as ws

from fixture_policy import PROFILE,PAGE_SHA,csp as fixture_csp,wire as fixture_wire
from staging import (CLOSE_POLL,HEARTBEAT_IDLE,LEGACY_DURATION,MAX_EXPLICIT_DURATION,
                     MAX_STAGE_TTL,QUICK_ROUTE,READY_PATH,STAGE_CONTROL,STAGE_CONTROLS,STAGE_CSP,
                     OWNER_SELECT_SECONDS,STAGE_CLIENT_IP,STAGE_INGRESS,STAGE_OWNER,STAGE_PORT,
                     STAGE_ZONE,STRICT_PER_IP_ACTIVE,VALUE,ingress_secret,key_id,owner_digest,
                     peer_key,valid_slug)

LOOP="127.0.0.1"
ZONE="quick.localhost"
ENROLL="enroll."+ZONE
TTL=120
MAX_SESSIONS=STRICT_PER_IP_ACTIVE
PER_IP=2
ENROLL_LIMIT=4
WINDOW=30
MAX_REQ=32*1024
MAX_RESP=256*1024
MAX_JSON=4*((MAX_RESP+2)//3)+4096
MAX_REQUESTS=30
MAX_REQUESTS_PER_SECOND=8
MAX_HEADER=8192
MAX_WORKERS=24
ASSIGNMENT=re.compile(QUICK_ROUTE)
CREDENTIAL=re.compile(r"[A-Za-z0-9_-]{43}")
JOB_ID=re.compile(r"[0-9a-f]{32}")
MIME=re.compile(r"[a-zA-Z0-9!#$&^_.+/-]+(?:;[ \t]*charset=[a-zA-Z0-9_.-]+)?")
SAFE_PATH=re.compile(r"/(?!/)[\x21-\x7e]{0,4095}")
NO_BODY=(204,205,304)

def payload(raw,max_size):
    if not isinstance(raw,str) or len(raw)>4*((max_size+2)//3):
        raise ValueError("payload exceeds bound")
    decoded=base64.b64decode(raw,validate=True)
    if len(decoded)>max_size: raise ValueError("payload exceeds bound")
    return decoded

class Duplicate(Exception): pass

def no_duplicates(items):
    data={}
    for k,v in items:
        if k in data: raise Duplicate()
        data[k]=v
    return data

@dataclasses.dataclass
class Job:
    wire: dict
    delivered: bool=False
    ready: threading.Event=dataclasses.field(default_factory=threading.Event)
    reply: tuple=None

@dataclasses.dataclass
class Lease:
    digest: bytes
    peer: str | bytes
    deadline: float | None
    started: float
    idle_deadline: float
    rolling_limit: bool=False
    owner: bytes | None=None
    selection: str | None=None
    fixture: bool=False
    fixture_confirmed: bool=False
    remaining: int=MAX_REQUESTS
    ws_path: str=None
    ws_origin: str=None
    ws_sid: str=None
    ws_job: Job=None
    online: bool=False
    job: Job=None
    ingress: collections.deque=dataclasses.field(default_factory=collections.deque)
    longer_ingress: collections.deque=dataclasses.field(default_factory=collections.deque)

class Relay(http.server.ThreadingHTTPServer):
    request_queue_size=16
    daemon_threads=True
    def __init__(self,port,ttl=TTL,ledger=None,stage_secret=None,clock=time.monotonic,
                 ip_key=None,max_active=MAX_SESSIONS):
        if port==10000 or not 0<=port<=65535: raise ValueError("invalid or reserved listen port")
        if not 1<=ttl<=(MAX_STAGE_TTL if stage_secret else TTL): raise ValueError("invalid pilot TTL")
        if stage_secret is not None and (ledger is None or not VALUE.fullmatch(stage_secret)):
            raise ValueError("HTTPS staging requires an issuance ledger and valid ingress secret")
        if type(max_active) is not int or not 1<=max_active<=MAX_SESSIONS:
            raise ValueError("invalid total active session cap")
        if ip_key is not None:
            if not stage_secret or not isinstance(ip_key,bytes) or len(ip_key)<32:
                raise ValueError("client IP quota requires private staging and a strong stable key")
            ledger.bind_ip_key(key_id(ip_key))
            ledger.prune_ips()
        super().__init__((LOOP,port),Handler)
        self.ttl=ttl
        self.ip_key=ip_key
        self.max_active=max_active
        self.next_prune=clock()+300
        self.clock=clock
        self.ledger=ledger
        self.stage_secret=stage_secret
        self.zone=STAGE_ZONE if stage_secret is not None else ZONE
        self.control_hosts=STAGE_CONTROLS if stage_secret is not None else frozenset((ENROLL,))
        self.external_port=STAGE_PORT if stage_secret is not None else self.server_port
        self.used_labels=set()
        self.leases={}
        self.offers={}
        self.enrolls=collections.defaultdict(collections.deque)
        self.lock=threading.Lock()
        self.slots=threading.BoundedSemaphore(MAX_WORKERS)
        self.ws_slots=threading.BoundedSemaphore(4)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            request.close(); return
        try: super().process_request(request,address)
        except BaseException:
            self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
    def service_actions(self):
        now=self.clock()
        with self.lock:self.cleanup(now)
        if self.ip_key is not None and now>=self.next_prune:
            self.next_prune=now+300
            # Periodic privacy cleanup is best-effort here; allocation always
            # prunes atomically and denies signup on an unavailable ledger.
            try:self.ledger.prune_ips()
            except sqlite3.Error:pass
    def drop(self,label):
        lease=self.leases.pop(label,None)
        if lease and lease.job:lease.job.ready.set()
        if lease and lease.ws_job:lease.ws_job.ready.set()
    def cleanup(self,now):
        for label,l in list(self.leases.items()):
            if l.idle_deadline<=now or (l.deadline is not None and l.deadline<=now):
                self.drop(label)
        for claimant,offer in list(self.offers.items()):
            if offer[0]<=now:del self.offers[claimant]
        for k,q in list(self.enrolls.items()):
            while q and q[0]+WINDOW<=now:q.popleft()
            if not q:del self.enrolls[k]
    def enroll(self,peer,nickname=None,origin_hint=None,duration=LEGACY_DURATION,owner=None,replace=None,fixture=False,ws_path=None,ws_origin=None):
        rolling=duration is not LEGACY_DURATION
        if rolling and (self.stage_secret is None or (duration is not None and
                        (type(duration) is not int or not 1<=duration<=MAX_EXPLICIT_DURATION))):
            raise ValueError("invalid explicit duration")
        effective=self.ttl if not rolling else duration
        with self.lock:
            now=self.clock();self.cleanup(now)
            strict=self.ip_key is not None
            if strict and (not isinstance(peer,bytes) or len(peer)!=32):
                raise ValueError("invalid private quota key")
            per_limit=STRICT_PER_IP_ACTIVE if strict else PER_IP
            mine=sum(l.peer==peer for l in self.leases.values())>=per_limit
            full=mine or len(self.leases)>=self.max_active
            claimant=(owner,peer)
            options={}
            if full and owner is not None:
                options={l.selection:label for label,l in self.leases.items()
                         if l.owner is not None and hmac.compare_digest(l.owner,owner)
                         and l.selection and l.online and (not mine or l.peer==peer)}
            chosen=None
            if replace is not None:
                held=self.offers.get(claimant)
                ref=replace["id"]
                if (not owner or not held or ref not in held[2] or ref not in options
                    or not hmac.compare_digest(held[1],replace["offer"])):
                    return {"error":"selection-unavailable"}
                chosen=options[ref]
            elif full:
                if owner is None:return None
                if options and (claimant in self.offers or len(self.offers)<64):
                    with self.ledger.connection() as conn:
                        ca_ok=self.ledger.cert_capacity(conn,int(time.time()))
                    if not ca_ok:return {"error":"replacement-budget-unavailable"}
                    offer=secrets.token_hex(16)
                    self.offers[claimant]=(now+OWNER_SELECT_SECONDS,offer,frozenset(options))
                    choices=[{"name":label,"id":ref} for ref,label in sorted(options.items(),key=lambda x:x[1])]
                    return {"error":"active-limit","offer":offer,"choices":choices}
                return {"error":"active-limit","offer":None,"choices":[]}
            if not strict:
                if len(self.enrolls)>=MAX_WORKERS and peer not in self.enrolls:return None
                q=self.enrolls[peer]
                if len(q)>=ENROLL_LIMIT:return None
            revocation=(chosen,self.leases[chosen].digest) if chosen is not None else None
            if self.ledger is not None:
                if nickname:
                    label=self.ledger.allocate(named="qt-"+nickname,strict=strict,revocation=revocation)
                else:
                    values=(f"qt-{origin_hint}-{secrets.token_hex(12)}" if origin_hint else
                            "qt-"+secrets.token_hex(16) for _ in range(8))
                    label=self.ledger.allocate(stems=values,strict=strict,revocation=revocation)
                if label is None:
                    return {"error":"replacement-budget-unavailable"} if chosen is not None else None
            else:
                for _ in range(8):
                    label="qt-"+secrets.token_hex(16)
                    if label not in self.used_labels:
                        self.used_labels.add(label);break
                else:return None
            if chosen is not None:
                self.drop(chosen);self.offers.pop(claimant,None)
            token=secrets.token_urlsafe(32)
            if not strict:q.append(now)
            deadline=None if effective is None else now+effective
            self.leases[label]=Lease(hashlib.sha256(token.encode()).digest(),peer,deadline,now,
                                     now+HEARTBEAT_IDLE,rolling,owner,
                                     secrets.token_hex(16) if owner is not None else None,fixture)
            self.leases[label].ws_path=ws_path
            self.leases[label].ws_origin=ws_origin
            protocol="https" if self.stage_secret else "http"
            return {"route":label,"token":token,"ttl_seconds":effective,
                    "url":f"{protocol}://{label}.{self.zone}:{self.external_port}/"}
    def get(self,label):
        self.cleanup(self.clock())
        return self.leases.get(label)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="QuickLab"
    sys_version=""
    def setup(self):
        self.request.settimeout(5)
        super().setup()
    def log_message(self,*args): pass
    def reply(self,status,data=b"",kind="text/plain",*,policy=None,cors=False,preflight=False):
        self.send_response(status)
        self.send_header("Cache-Control","no-store")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("X-Content-Type-Options","nosniff")
        if self.server.stage_secret is not None:
            self.send_header("Content-Security-Policy",policy or STAGE_CSP)
        if policy or cors:
            self.send_header("X-Netunnel-Synthetic-Fixture",PROFILE)
        if cors:
            self.send_header("Access-Control-Allow-Origin","null")
            if preflight:
                self.send_header("Access-Control-Allow-Methods","POST")
                self.send_header("Access-Control-Allow-Headers","Content-Type")
                self.send_header("Vary","Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
            else:self.send_header("Vary","Origin")
        if status not in NO_BODY:
            self.send_header("Content-Type",kind)
            self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        if self.command!="HEAD" and status not in NO_BODY:self.wfile.write(data)
    def problem(self,status): self.reply(status,f"{status}\n".encode())
    def jsonreply(self,status,data):
        self.reply(status,json.dumps(data,separators=(",",":")).encode(),"application/json")
    def read_body(self,maximum):
        lengths=self.headers.get_all("Content-Length",[])
        if self.headers.get("Transfer-Encoding") is not None or len(lengths)>1:
            self.problem(400);return None
        if not lengths:return b""
        if not re.fullmatch(r"[0-9]{1,7}",lengths[0]):
            self.problem(400);return None
        n=int(lengths[0])
        if n>maximum:self.problem(413);return None
        data=self.rfile.read(n)
        if len(data)!=n:self.problem(400);return None
        return data
    def exchange(self):
        try:self.route()
        except sqlite3.Error:self.problem(503)
        except (OSError,TimeoutError):pass
    do_GET=do_HEAD=do_POST=do_OPTIONS=exchange
    def route(self):
        hosts=self.headers.get_all("Host",[])
        if len(hosts)!=1 or sum(len(k)+len(v)+4 for k,v in self.headers.items())>MAX_HEADER:
            self.problem(400);return
        host,sep,port=hosts[0].partition(":")
        if self.server.stage_secret:
            ingress=self.headers.get_all(STAGE_INGRESS,[])
            if (self.client_address[0]!=LOOP or len(ingress)!=1 or not VALUE.fullmatch(ingress[0])
                or not secrets.compare_digest(ingress[0],self.server.stage_secret)):
                self.problem(403);return
            if port!=str(self.server.external_port):
                self.problem(421);return
        elif sep and port!=str(self.server.external_port):
            self.problem(421);return
        parts=self.raw_requestline.rstrip(b"\r\n").split(b" ")
        try:target=parts[1].decode("ascii")
        except (IndexError,UnicodeError):self.problem(400);return
        if len(parts)!=3 or not SAFE_PATH.fullmatch(target) or "#" in target or "\\" in target:
            self.problem(400);return
        if host in self.server.control_hosts:
            identity=self.client_address[0]
            if self.server.ip_key is not None:
                marks=self.headers.get_all(STAGE_CLIENT_IP,[])
                if len(marks)!=1:self.problem(403);return
                try:identity=peer_key(marks[0],self.server.ip_key)
                except ValueError:self.problem(403);return
            self.control(target,identity);return
        label,dot,suffix=host.partition(".")
        if suffix!=self.server.zone or not ASSIGNMENT.fullmatch(label) or target.startswith("/v1/"):
            self.problem(404);return
        if self.server.stage_secret and target==READY_PATH:
            if self.command not in ("GET","HEAD"):
                self.problem(405);return
            with self.server.lock:
                lease=self.server.get(label)
                ready=bool(lease and lease.online)
            if ready:self.reply(200,b"netunnel-quick-ready\n")
            else:self.problem(404)
            return
        with self.server.lock:
            staged=self.server.get(label)
            fixture_claim=bool(self.server.stage_secret and staged and staged.fixture)
            synthetic=bool(fixture_claim and staged.fixture_confirmed)
        if self.headers.get("Upgrade") is not None or self.headers.get("Sec-WebSocket-Key") is not None:
            return self.upgrade(label,target,hosts[0])
        if self.command=="OPTIONS":
            if not synthetic:
                self.problem(501);return
            if (target!="/echo" or self.headers.get_all("Origin",[])!=["null"]
                or self.headers.get_all("Access-Control-Request-Method",[])!=["POST"]
                or [x.lower() for x in self.headers.get_all("Access-Control-Request-Headers",[])]!=["content-type"]
                or self.headers.get_all("Access-Control-Request-Private-Network",[])):
                self.problem(403);return
            if self.read_body(0)!=b"":return
            self.reply(204,cors=True,preflight=True)
            return
        data=self.read_body(MAX_REQ)
        if data is None:return
        if self.command in ("GET","HEAD") and data:
            self.problem(400);return
        content_type=self.headers.get("Content-Type","")
        if content_type and not MIME.fullmatch(content_type):
            self.problem(415);return
        allowed_output=fixture_wire(self.command,target,data) if synthetic else None
        origins=self.headers.get_all("Origin",[])
        if allowed_output and origins and (origins!=["null"] or
                                           (self.command=="POST" and content_type!="application/octet-stream")):
            self.problem(403);return
        wants_cors=bool(allowed_output and origins==["null"])
        with self.server.lock:
            lease=self.server.get(label)
            now=self.server.clock()
            if lease:
                while lease.ingress and lease.ingress[0]+1<=now:lease.ingress.popleft()
                while lease.longer_ingress and lease.longer_ingress[0]+TTL<=now:lease.longer_ingress.popleft()
            if not lease:code=404
            elif len(lease.ingress)>=MAX_REQUESTS_PER_SECOND or (lease.rolling_limit and
                 len(lease.longer_ingress)>=MAX_REQUESTS) or (not lease.rolling_limit and lease.remaining<=0):code=429
            elif lease.job:code=503
            else:
                code=0
                if lease.rolling_limit:lease.longer_ingress.append(now)
                else:lease.remaining-=1
                lease.ingress.append(now)
                job=Job({"id":secrets.token_hex(16),"path":target,
                         "method":self.command,"type":content_type,
                         "body":base64.b64encode(data).decode()})
                lease.job=job
        if code:self.problem(code);return
        delay=4 if lease.deadline is None else min(4,max(0,lease.deadline-self.server.clock()))
        job.ready.wait(delay)
        with self.server.lock:
            current=self.server.get(label)
            reply=job.reply if current is lease else None
            if lease.job is job:lease.job=None
        if reply is None:self.problem(504);return
        # Never authorize a cross-origin response from arbitrary tenant bytes.
        # Only our specific, pure fixture replies can obtain this CORS grant.
        policy=None
        if fixture_claim and self.command=="GET" and target=="/":
            verified=(reply[0]==200 and reply[2]=="text/html; charset=utf-8"
                      and hashlib.sha256(reply[1]).hexdigest()==PAGE_SHA)
            with self.server.lock:
                active=self.server.get(label)
                if active is lease:
                    active.fixture_confirmed=verified
                    if verified:policy=fixture_csp(hosts[0])
        if wants_cors and reply!=(200,allowed_output[1],allowed_output[0]):
            self.problem(502);return
        self.reply(*reply,policy=policy,cors=wants_cors)
    def upgrade(self,label,target,host):
        # This entry is after the exact issued host, private ingress and reserved
        # path checks. It never forwards a socket or any visitor credentials.
        if self.command!="GET" or self.request_version!="HTTP/1.1":
            return self.problem(400)
        try:key,origin,subs=ws.handshake(self.headers)
        except (ValueError,TypeError):return self.problem(400)
        if not self.server.stage_secret:return self.problem(403)
        sid=secrets.token_hex(16)
        with self.server.lock:
            lease=self.server.get(label)
            if not lease or not lease.ws_path or not lease.online or target.partition("?")[0]!=lease.ws_path:
                code=404
            elif origin is not None and origin not in (f"https://{host}",lease.ws_origin):
                code=403
            elif lease.ws_sid is not None:code=429
            else:
                now=self.server.clock()
                while lease.ingress and lease.ingress[0]+1<=now:lease.ingress.popleft()
                while lease.longer_ingress and lease.longer_ingress[0]+TTL<=now:lease.longer_ingress.popleft()
                if (len(lease.ingress)>=MAX_REQUESTS_PER_SECOND or
                    (lease.rolling_limit and len(lease.longer_ingress)>=MAX_REQUESTS) or
                    (not lease.rolling_limit and lease.remaining<=0) or not self.server.ws_slots.acquire(False)):
                    code=429
                else:
                    if lease.rolling_limit:lease.longer_ingress.append(now)
                    else:lease.remaining-=1
                    lease.ingress.append(now)
                    lease.ws_sid=sid
                    code=0
        if code:return self.problem(code)
        def event(verb,*,wait=4,**params):
            job=Job(dict(id=secrets.token_hex(16),sid=sid,ws=verb,**params))
            with self.server.lock:
                if self.server.get(label) is not lease or lease.ws_sid!=sid:return None
                lease.ws_job=job
            job.ready.wait(wait)
            with self.server.lock:
                if lease.ws_job is job:lease.ws_job=None
                if self.server.get(label) is not lease:return None
                result=job.reply
            if not result or result[0]!=200 or result[2]!="application/json":return None
            try:
                val=json.loads(result[1],object_pairs_hook=no_duplicates)
                return val if isinstance(val,dict) else None
            except (ValueError,Duplicate,RecursionError):return None
        conn=watch=None
        opened=False
        end_code=1011
        try:
            chosen=event("open",path=target,origin=origin,protocols=subs)
            if chosen is None or set(chosen)!={"protocol"}:return self.problem(502)
            selected=chosen["protocol"]
            if selected is not None and selected not in subs:return self.problem(502)
            opened=True
            self.protocol_version="HTTP/1.1"
            self.send_response(101)
            self.send_header("Connection","Upgrade");self.send_header("Upgrade","websocket")
            self.send_header("Sec-WebSocket-Accept",ws.accept(key))
            if selected:self.send_header("Sec-WebSocket-Protocol",selected)
            self.end_headers()
            self.close_connection=True
            conn=ws.visitor_socket(self)
            budget=ws.Budget()
            watch=ws.Watch(conn.socket,budget)
            while budget.alive():
                p=ws.poll_socket(conn)
                if p is not None and p[0]=="c":
                    end_code=ws.closecode(p[1])
                    break
                budget.add(p)
                wait=max(0,min(4,budget.until()-time.monotonic()))
                if not wait:raise ws.DeadlineReached("expired WS session")
                reply=event("tick",wait=wait,input=p)
                if not budget.alive():raise ws.DeadlineReached("expired WS session")
                if reply is None or set(reply)!={"output"}:break
                q=reply["output"]
                budget.add(q)
                ws.deliver(conn,q)
                if q is not None and q[0]=="c":
                    end_code=ws.closecode(q[1])
                    break
                if p is None and q is None:time.sleep(.04)
            else:end_code=1001
        except ws.DeadlineReached:
            end_code=1001
        except (ValueError,UnicodeError):
            end_code=1008
        except (OSError,TimeoutError):
            pass
        except Exception as exc:
            from websockets.exceptions import WebSocketException
            if not isinstance(exc,WebSocketException):raise
        finally:
            try:
                if conn:
                    try:conn.close(end_code)
                    except OSError:pass
                    finally:
                        if watch:watch.stop()
                if opened:event("end",code=end_code)
            finally:
                with self.server.lock:
                    if lease.ws_sid==sid:
                        lease.ws_sid=None
                        lease.ws_job=None
                self.server.ws_slots.release()

    def control(self,target,identity):
        if self.headers.get("Origin") is not None:
            self.problem(403);return
        if self.command!="POST":
            self.problem(405);return
        if target=="/v1/enroll":
            if self.headers.get("Content-Type")!="application/json":
                self.problem(415);return
            raw=self.read_body(1024 if self.server.stage_secret else 2)
            if raw is None:return
            if self.headers.get("Authorization") is not None:
                self.problem(400);return
            owners=self.headers.get_all(STAGE_OWNER,[])
            owner=None
            if owners:
                if len(owners)!=1 or not self.server.stage_secret:
                    self.problem(403);return
                try:
                    secret=self.server.ip_key or self.server.stage_secret.encode("ascii")
                    owner=owner_digest(owners[0],secret)
                except ValueError:
                    self.problem(403);return
            try:
                params=json.loads(raw,object_pairs_hook=no_duplicates)
                if not isinstance(params,dict) or set(params)-{"name","port","duration_seconds","replace","fixture","ws_path","ws_origin"} or (params and not self.server.stage_secret):
                    raise ValueError()
                name,port=params.get("name"),params.get("port")
                duration=params.get("duration_seconds",LEGACY_DURATION)
                if duration is not LEGACY_DURATION and duration is not None and (
                        type(duration) is not int or not 1<=duration<=MAX_EXPLICIT_DURATION):raise ValueError()
                if "name" in params and not valid_slug(name):raise ValueError()
                if "port" in params and (type(port) is not int or not 1<=port<=65535 or port==10000):raise ValueError()
                fixture=params.get("fixture")
                if "fixture" in params and fixture!=PROFILE:raise ValueError()
                ws_path,ws_origin=params.get("ws_path"),params.get("ws_origin")
                if "ws_path" in params:
                    if fixture or not ws.path_ok(ws_path) or port is None:raise ValueError()
                    ws.dependency()
                if "ws_origin" in params and (not ws_path or not ws.origin_ok(ws_origin)):raise ValueError()
                replace=params.get("replace")
                if "replace" in params and (not isinstance(replace,dict) or set(replace)!={"id","offer"}
                   or not all(isinstance(x,str) and JOB_ID.fullmatch(x) for x in replace.values())):raise ValueError()
            except (ValueError,Duplicate,TypeError,RecursionError):
                self.problem(400);return
            if replace is not None and owner is None:
                self.problem(403);return
            try:assigned=self.server.enroll(identity,name,port,duration,owner,replace,fixture==PROFILE,ws_path,ws_origin)
            except sqlite3.Error:
                self.problem(503);return
            if assigned:
                if "error" in assigned:self.jsonreply(409,assigned)
                else:self.jsonreply(201,assigned)
            else:self.problem(429)
            return
        if target not in ("/v1/poll","/v1/reply"):
            self.problem(404);return
        auths=self.headers.get_all("Authorization",[])
        names=self.headers.get_all("X-Quick-Route",[])
        if len(auths)!=1 or len(names)!=1:
            self.problem(401);return
        kind,sep,key=auths[0].partition(" ")
        label=names[0]
        if kind!="Bearer" or not CREDENTIAL.fullmatch(key) or not ASSIGNMENT.fullmatch(label):
            self.problem(401);return
        digest=hashlib.sha256(key.encode()).digest()
        def match():
            l=self.server.get(label)
            if l is None:
                if self.server.ledger is not None and self.server.ledger.was_revoked(label,digest):return None,423
                return None,410
            if not hmac.compare_digest(l.digest,digest):return None,401
            return l,0
        with self.server.lock:
            _,reason=match()
        if reason:self.problem(reason);return
        if target=="/v1/poll":
            action=self.read_body(len(CLOSE_POLL))
            if action is None:return
            if action not in (b"",CLOSE_POLL):self.problem(400);return
            data=None
            with self.server.lock:
                lease,reason=match()
                if lease and action==CLOSE_POLL:self.server.drop(label)
                elif lease:
                    lease.online=True
                    lease.idle_deadline=self.server.clock()+HEARTBEAT_IDLE
                    job=lease.job
                    if not job or job.delivered:job=lease.ws_job
                    if job and not job.delivered:
                        job.delivered=True
                        data=job.wire
            if reason:self.problem(reason)
            elif data:self.jsonreply(200,data)
            else:self.reply(204)
            return
        raw=self.read_body(MAX_JSON)
        if raw is None:return
        try:
            msg=json.loads(raw,object_pairs_hook=no_duplicates)
            if not isinstance(msg,dict) or set(msg)!={"id","status","type","body"}:raise ValueError()
            if not isinstance(msg["id"],str) or not JOB_ID.fullmatch(msg["id"]):raise ValueError()
            st,mt=msg["status"],msg["type"]
            if type(st) is not int or not (200<=st<=299 or 400<=st<=599):raise ValueError()
            if not isinstance(mt,str) or not MIME.fullmatch(mt):raise ValueError()
            data=payload(msg["body"],MAX_RESP)
        except (ValueError,Duplicate,TypeError,RecursionError):
            self.problem(400);return
        with self.server.lock:
            lease,reason=match()
            job=lease.job if lease else None
            if lease and (job is None or msg["id"]!=job.wire["id"]):job=lease.ws_job
            ok=job and job.delivered and job.reply is None and msg["id"]==job.wire["id"]
            if ok:
                lease.idle_deadline=self.server.clock()+HEARTBEAT_IDLE
                job.reply=(st,data,mt);job.ready.set()
        if reason:self.problem(reason)
        elif ok:self.reply(204)
        else:self.problem(409)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port",type=int,default=18482)
    p.add_argument("--ask-port",type=int,help="optional private Caddy ask listener")
    p.add_argument("--ask-zone",help="exact DNS suffix to authorize as qt-name.suffix")
    p.add_argument("--ask-db",help="private persistent issuance ledger")
    p.add_argument("--lease-ttl",type=int,default=TTL,help="lease in seconds (up to 600 for HTTPS staging)")
    p.add_argument("--staging-https",action="store_true",help="use pre-approved TLS staging authority through local Caddy")
    p.add_argument("--ingress-secret-file",help="owner-only file containing the shared Caddy-to-broker token")
    policy=p.add_mutually_exclusive_group()
    policy.add_argument("--require-client-ip",action="store_true",help="require authenticated direct-peer marker from the private edge")
    policy.add_argument("--shared-loopback-quota",action="store_true",help="isolated lab only; conservative shared loopback cap")
    p.add_argument("--ip-key-file",help="persistent owner-only signup HMAC key, separate from ingress secret")
    p.add_argument("--cert-limit",type=int,help="maximum distinct certificate approvals in the rolling CA window (strict default 20)")
    p.add_argument("--cert-window-days",type=int,help="length of the rolling certificate approval window (strict default 7)")
    p.add_argument("--max-active",type=int,default=MAX_SESSIONS,help="total active tunnels, between 1 and 15")
    a=p.parse_args()
    opts=(a.ask_port,a.ask_zone,a.ask_db)
    if any(val is not None for val in opts) and not all(val is not None for val in opts):
        p.error("--ask-port, --ask-zone and --ask-db must be supplied together")
    if a.staging_https != bool(a.ingress_secret_file):
        p.error("--staging-https and --ingress-secret-file must be supplied together")
    if a.staging_https and (a.ask_zone!=STAGE_ZONE or a.ask_port is None):
        p.error("--staging-https requires the private Caddy gate and fixed staging zone")
    if a.require_client_ip!=bool(a.ip_key_file):
        p.error("--require-client-ip and --ip-key-file must be supplied together")
    if a.staging_https!=bool(a.require_client_ip or a.shared_loopback_quota):
        p.error("--staging-https requires explicit --require-client-ip (or --shared-loopback-quota for an isolated lab)")
    if not 1<=a.max_active<=MAX_SESSIONS:p.error("max-active outside 1..15")
    if not 1<=a.lease_ttl<=(MAX_STAGE_TTL if a.staging_https else TTL):p.error("lease exceeds allowed TTL")
    if a.ask_port is None and (a.cert_limit is not None or a.cert_window_days is not None):
        p.error("certificate limits require a private Ask listener and ledger")
    ledger=secret=ip_key=None
    if a.ask_port is not None:
        if not 1024<=a.ask_port<=65535 or a.ask_port in (10000,a.port):
            p.error("ask port must be a distinct, unreserved port in 1024..65535")
        from caddy_ask import Ask,Ledger,STRICT_CERT_LIMIT,STRICT_CERT_WINDOW_DAYS,validated_zone
        try:
            validated_zone(a.ask_zone)
            ca_limit,ca_days=a.cert_limit,a.cert_window_days
            if a.require_client_ip or ca_limit is not None or ca_days is not None:
                if ca_limit is None:ca_limit=STRICT_CERT_LIMIT
                if ca_days is None:ca_days=STRICT_CERT_WINDOW_DAYS
            ledger=Ledger(a.ask_db,cert_limit=ca_limit,cert_window_days=ca_days)
            if a.staging_https:secret=ingress_secret(a.ingress_secret_file)
            if a.require_client_ip:
                raw=ingress_secret(a.ip_key_file)
                if secrets.compare_digest(secret,raw):raise ValueError("IP quota key must be distinct from ingress secret")
                ip_key=raw.encode("ascii")
        except (OSError,ValueError,sqlite3.Error) as exc:p.error(str(exc))
    with contextlib.ExitStack() as owned:
        try:
            server=owned.enter_context(Relay(a.port,ttl=a.lease_ttl,ledger=ledger,stage_secret=secret,
                                             ip_key=ip_key,max_active=a.max_active))
        except (OSError,ValueError,sqlite3.Error) as exc:p.error(str(exc))
        if ledger is not None:
            ask=owned.enter_context(Ask(a.ask_port,server,a.ask_zone))
            t=threading.Thread(target=ask.serve_forever,daemon=True);t.start()
            owned.callback(ask.shutdown)
            print(f"Private Caddy Ask on {LOOP}:{ask.server_port} for exact issued names under {a.ask_zone}",flush=True)
        if secret:
            print(f"Quick HTTPS staging broker for {STAGE_CONTROL}:{STAGE_PORT} (legacy alias enabled) at {LOOP}:{server.server_port}",flush=True)
        else:print(f"Quick lab only: {ENROLL} on {LOOP}:{server.server_port}",flush=True)
        server.serve_forever()

if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:pass
