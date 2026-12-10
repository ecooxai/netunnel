#!/usr/bin/env python3
"""Caddy-to-Quick ingress adapter. A permission-restricted UDS, no public TCP."""
import argparse
import base64
import hashlib
import hmac
import select
import socket
import time
import ipaddress
import importlib.util
from http.client import HTTPConnection, HTTPException, HTTPResponse
from http.server import BaseHTTPRequestHandler
import os
from pathlib import Path
import re
import socketserver
import stat
import threading

PEER="X-Netunnel-Quick-Client-IP"
OWNER="X-Netunnel-Quick-Owner"
VALUE=re.compile(r"[A-Za-z0-9_-]{43}\Z")
CONTROLS=frozenset(("dotnet.ddnsgeek.com:10443","t.dotnet.ddnsgeek.com:10443"))
ROUTE=r"qt-[a-z0-9](?:[a-z0-9-]{0,58}[a-z0-9])?"
LABEL=re.compile(ROUTE+r"\Z")
GUEST=re.compile(ROUTE+r"\.dotnet\.ddnsgeek\.com:10443\Z")
LIMIT=360*1024
CTLS=frozenset(("/v1/enroll","/v1/poll","/v1/reply"))
RESPONSE=("Content-Type","Cache-Control","X-Content-Type-Options","Referrer-Policy","Retry-After")
GENERIC_CSP="sandbox allow-scripts; default-src 'self' data:; worker-src 'none'; child-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'"
FIXTURE_MARK="X-Netunnel-Synthetic-Fixture"

def _fixture_policy():
 # Source checkout, or installed next to the pinned quick/ package. Never
 # import an arbitrary module by name from the working directory or PYTHONPATH.
 here=Path(__file__).resolve()
 for path in [d/"quick"/"fixture_policy.py" for d in (here.parent,*here.parents[2:3])]:
  if path.is_file():
   spec=importlib.util.spec_from_file_location("_netunnel_quick_fixture",path)
   mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
   return mod
 return None    # Older standalone bridge installs fail closed for fixture CORS.

FIXTURE=_fixture_policy()

def guest_policy(host,method,target,headers,request,res,body):
 out={"Content-Security-Policy":GENERIC_CSP}
 if not FIXTURE or res.headers.get_all(FIXTURE_MARK,[])!=[FIXTURE.PROFILE]:return out
 kind=res.getheader("Content-Type")
 if (res.status==200 and method=="GET" and target=="/" and kind=="text/html; charset=utf-8"
     and hashlib.sha256(body).hexdigest()==FIXTURE.PAGE_SHA):
  out["Content-Security-Policy"]=FIXTURE.csp(host)
 if (headers.get_all("Origin",[])!=["null"] or res.headers.get_all("Access-Control-Allow-Origin",[])!=["null"]
     or res.headers.get_all("Access-Control-Allow-Credentials")):return out
 if method=="OPTIONS":
  if (target=="/echo" and res.status==204 and not request and not body
      and headers.get_all("Access-Control-Request-Method",[])==["POST"]
      and [v.lower() for v in headers.get_all("Access-Control-Request-Headers",[])]==["content-type"]
      and not headers.get_all("Access-Control-Request-Private-Network")
      and res.headers.get_all("Access-Control-Allow-Methods",[])==["POST"]
      and res.headers.get_all("Access-Control-Allow-Headers",[])==["Content-Type"]):
   out.update({"Access-Control-Allow-Origin":"null","Access-Control-Allow-Methods":"POST",
               "Access-Control-Allow-Headers":"Content-Type","Vary":"Origin, Access-Control-Request-Method, Access-Control-Request-Headers"})
 elif res.status==200:
  expected=FIXTURE.wire(method,target,request)
  if (expected and (kind,body)==expected and
      (method!="POST" or headers.get_all("Content-Type",[])==["application/octet-stream"])):
   out.update({"Access-Control-Allow-Origin":"null","Vary":"Origin"})
 return out

# Broker validates frames, lease, selected path and Origin. The adapter never
# connects to a visitor-supplied address, and will not switch for an ordinary
# HTTP response. Declining extensions leaves messages uncompressed on both legs.
_GUID="258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TOKEN=re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
WS_WIRE_LIMIT=1024*1024+65536  # Broker separately caps aggregate payload at 1 MiB.
WS_IDLE=30
WS_LIFETIME=120
WS_CLOSE_GRACE=2  # broker stops admitting app data at its original deadline

def _one(headers,key):
 values=headers.get_all(key,[])
 if len(values)!=1:raise ValueError("expected one header")
 return values[0]

def _tokens(value,maximum):
 values=[v.strip(" \t") for v in value.split(",")]
 if len(values)>maximum or any(not _TOKEN.fullmatch(v) or len(v)>128 for v in values):
  raise ValueError("invalid header token")
 return values

def _has_upgrade(headers):
 return "upgrade" in {v.lower() for v in _tokens(_one(headers,"Connection"),8)}

def _accept(key):
 return base64.b64encode(hashlib.sha1((key+_GUID).encode("ascii")).digest()).decode("ascii")

class _Unbuffered:
 # HTTPResponse may otherwise read bytes beyond the 101 header into its private
 # buffer: a server-first message sent with the 101 must reach the visitor.
 def __init__(self,sock):self.sock=sock
 def makefile(self,mode):return self.sock.makefile(mode,buffering=0)

def _pump(a,b,visitor_reader):
 peers={a:b,b:a}
 for sock in peers:sock.setblocking(False)
 pending={a:bytearray(),b:bytearray()}
 # The standard HTTP request reader can prefetch the first masked frame.
 # Drain it once in nonblocking mode; the remaining bytes stay on the socket.
 first=visitor_reader.read1(16384)
 if first:pending[b].extend(first)
 reads=set(peers); started=last=time.monotonic(); total=len(first or b"")
 while True:
  now=time.monotonic();remaining=min(started+WS_LIFETIME,last+WS_IDLE)+WS_CLOSE_GRACE-now
  if remaining<=0:return
  if len(reads)<2 and not any(pending.values()):return
  watch=[s for s in reads if not pending[peers[s]]]
  write=[s for s in peers if pending[s]]
  ready,writable,_=select.select(watch,write,[],remaining)
  for sock in writable:
   try:n=sock.send(pending[sock])
   except BlockingIOError:continue
   if not n:return
   del pending[sock][:n]
  for sock in ready:
   try:data=sock.recv(16384)
   except BlockingIOError:continue
   if not data:
    reads.discard(sock);continue
   total+=len(data)
   if total>WS_WIRE_LIMIT:return
   pending[peers[sock]].extend(data);last=time.monotonic()

def direct_peer(value):
 # Only a bare socket address captured by Caddy; no XFF list, port or IPv6 scope.
 if len(value)>45 or not re.fullmatch(r"[0-9A-Fa-f:.]+",value):
  raise ValueError("not a bare client IP")
 ip=ipaddress.ip_address(value)
 if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped is not None:ip=ip.ipv4_mapped
 if ip.is_unspecified or ip.is_multicast:raise ValueError("not a direct peer")
 return str(ip)

def read_secret(path):
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  st=os.fstat(f.fileno())
  if st.st_uid!=os.getuid() or st.st_mode&0o077 or not stat.S_ISREG(st.st_mode):
   raise ValueError("invalid credential metadata")
  v=f.read(46).decode("ascii").strip()
 if not VALUE.fullmatch(v):raise ValueError("invalid credential size")
 return v

class Gateway(BaseHTTPRequestHandler):
 server_version="QuickLocal"
 sys_version=""
 def setup(self):
  super().setup();self.connection.settimeout(8)
 def log_message(self,*_):pass
 def problem(self,status):
  self.send_response(status);self.send_header("Content-Length","0");self.end_headers()
 def websocket(self,host,target):
  if host in CONTROLS or self.command!="GET" or self.request_version!="HTTP/1.1":
   return self.problem(400)
  try:
   headers=self.headers
   if (_one(headers,"Upgrade").lower()!="websocket" or not _has_upgrade(headers)
       or _one(headers,"Sec-WebSocket-Version")!="13"):raise ValueError()
   key=_one(headers,"Sec-WebSocket-Key")
   raw=base64.b64decode(key,validate=True)
   if len(raw)!=16 or base64.b64encode(raw).decode("ascii")!=key:raise ValueError()
   origins=headers.get_all("Origin",[])
   if len(origins)>1 or origins and (origins[0]=="null" or not re.fullmatch(
       r"https?://[A-Za-z0-9.\[\]:-]{1,255}",origins[0])):raise ValueError()
   profiles=headers.get_all("Sec-WebSocket-Protocol",[])
   if len(profiles)>1:raise ValueError()
   offered=_tokens(profiles[0],8) if profiles else []
   if len(set(offered))!=len(offered):raise ValueError()
  except (ValueError,UnicodeError):return self.problem(400)
  if not self.server.ws_slots.acquire(False):return self.problem(429)
  peer=HTTPConnection("127.0.0.1",self.server.upstream,timeout=9)
  switched=False
  try:
   new_key=base64.b64encode(os.urandom(16)).decode("ascii")
   # Deliberate allowlist: no cookies, authorization, forwarding headers,
   # extension offers, or visitor-supplied ingress/owner credentials.
   h={"Host":host,"Connection":"Upgrade","Upgrade":"websocket","Sec-WebSocket-Version":"13",
      "Sec-WebSocket-Key":new_key,"X-Netunnel-Quick-Ingress":self.server.secret}
   if origins:h["Origin"]=origins[0]
   if offered:h["Sec-WebSocket-Protocol"]=", ".join(offered)
   peer.request("GET",target,headers=h)
   with HTTPResponse(_Unbuffered(peer.sock)) as res:
    res.begin()
    if res.status!=101:return self.problem(res.status if 400<=res.status<=599 else 502)
    if (res.version!=11 or _one(res.headers,"Upgrade").lower()!="websocket" or not _has_upgrade(res.headers)
        or not hmac.compare_digest(_one(res.headers,"Sec-WebSocket-Accept"),_accept(new_key))
        or any(k in res.headers for k in ("Sec-WebSocket-Extensions","Transfer-Encoding","Content-Length"))):
     return self.problem(502)
    selected=res.headers.get_all("Sec-WebSocket-Protocol",[])
    if len(selected)>1 or selected and selected[0] not in offered:return self.problem(502)
   # Only the upgrade response uses HTTP/1.1. Never pass upstream response
   # headers wholesale, especially Set-Cookie and Sec-WebSocket-Extensions.
   self.protocol_version="HTTP/1.1";switched=True
   self.send_response_only(101);self.send_header("Connection","Upgrade");self.send_header("Upgrade","websocket")
   self.send_header("Sec-WebSocket-Accept",_accept(key))
   if selected:self.send_header("Sec-WebSocket-Protocol",selected[0])
   self.end_headers();self.wfile.flush();_pump(self.connection,peer.sock,self.rfile)
  except (OSError,HTTPException,ValueError):
   if not switched:return self.problem(502)
  finally:
   peer.close();self.server.ws_slots.release()
 def go(self):
  self.close_connection=True
  hosts=self.headers.get_all("Host",[])
  if len(hosts)!=1 or sum(len(k)+len(v)+4 for k,v in self.headers.items())>8192:return self.problem(400)
  host=hosts[0]
  if host not in CONTROLS and not GUEST.fullmatch(host):return self.problem(421)
  fields=self.raw_requestline.rstrip(b"\r\n").split(b" ")
  try:target=fields[1].decode("ascii")
  except (UnicodeError,IndexError):return self.problem(400)
  if len(fields)!=3 or not re.fullmatch(r"/[^\x00-\x20#\\\x7f]{0,12500}",target) or target.startswith("//"):
   return self.problem(400)
  if host in CONTROLS and (self.command!="POST" or target not in CTLS):return self.problem(404)
  if host not in CONTROLS and (target=="/v1" or target.startswith("/v1/")):return self.problem(404)
  length=self.headers.get_all("Content-Length",[])
  if (len(length)>1 or self.headers.get_all("Transfer-Encoding") or length and
      (not re.fullmatch(r"[0-9]{1,7}",length[0]) or int(length[0])>LIMIT)):return self.problem(413)
  n=int(length[0]) if length else 0
  if n and self.command!="POST":return self.problem(400)
  if any(self.headers.get_all(k) for k in ("Upgrade","Sec-WebSocket-Key","Sec-WebSocket-Version")):
   if n or self.headers.get("Expect"):return self.problem(400)
   return self.websocket(host,target)
  h={"Host":host,"Content-Length":str(n),"X-Netunnel-Quick-Ingress":self.server.secret}
  for k in ("Content-Type","Origin"):
   vals=self.headers.get_all(k,[])
   if len(vals)>1:return self.problem(400)
   if vals:h[k]=vals[0]
  if self.command=="OPTIONS":
   if (host in CONTROLS or target!="/echo" or n or h.get("Origin")!="null" or
       self.headers.get_all("Access-Control-Request-Method",[])!=["POST"] or
       [v.lower() for v in self.headers.get_all("Access-Control-Request-Headers",[])]!=["content-type"] or
       self.headers.get_all("Access-Control-Request-Private-Network")):return self.problem(403)
   h["Access-Control-Request-Method"]="POST";h["Access-Control-Request-Headers"]="content-type"
  if host in CONTROLS:
   if self.server.require_client_ip:
    ips=self.headers.get_all(PEER,[])
    if len(ips)!=1:return self.problem(403)
    try:h[PEER]=direct_peer(ips[0])
    except ValueError:return self.problem(403)
   auth=self.headers.get_all("Authorization",[])
   names=self.headers.get_all("X-Quick-Route",[])
   owners=self.headers.get_all(OWNER,[])
   if owners:
    if target!="/v1/enroll" or len(owners)!=1 or not VALUE.fullmatch(owners[0]):return self.problem(400)
    h[OWNER]=owners[0]
   if target!="/v1/enroll":
    if (len(auth)!=1 or len(names)!=1 or not auth[0].startswith("Bearer ") or
        not VALUE.fullmatch(auth[0][7:]) or not LABEL.fullmatch(names[0])):return self.problem(401)
    h["Authorization"]=auth[0]
    h["X-Quick-Route"]=names[0]
   elif auth or names:return self.problem(400)
  peer=HTTPConnection("127.0.0.1",self.server.upstream,timeout=9)
  try:
   data=bytearray()
   while len(data)<n:
    chunk=self.rfile.read(n-len(data))
    if not chunk:return self.problem(400)
    data.extend(chunk)
   peer.request(self.command,target,body=data,headers=h)
   response=peer.getresponse()
   if response.status==101:return self.problem(502)
   body=response.read(LIMIT+1)
   if len(body)>LIMIT:return self.problem(502)
  except (OSError,HTTPException,ValueError):return self.problem(502)
  finally:peer.close()
  policy=(guest_policy(host,self.command,target,self.headers,data,response,body)
          if host not in CONTROLS else {})
  self.send_response(response.status)
  for k,v in policy.items():self.send_header(k,v)
  headers=RESPONSE if host not in CONTROLS else RESPONSE+("Content-Security-Policy",)
  for k in headers:
   v=response.getheader(k)
   if v and "\r" not in v and "\n" not in v:self.send_header(k,v)
  head_length=response.getheader("Content-Length")
  self.send_header("Content-Length",head_length if self.command=="HEAD" and head_length and head_length.isdecimal() else str(len(body)))
  self.end_headers()
  if self.command!="HEAD":
   try:self.wfile.write(body)
   except OSError:pass
 do_GET=do_HEAD=do_POST=do_OPTIONS=go

class UnixGateway(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
 daemon_threads=True
 def __init__(self,path,upstream,secret,require_client_ip=False):
  self.upstream=upstream;self.secret=secret;self.require_client_ip=require_client_ip;self.slots=threading.BoundedSemaphore(24);self.ws_slots=threading.BoundedSemaphore(4)
  super().__init__(path,Gateway)
 def process_request(self,request,addr):
  if not self.slots.acquire(False):
   self.shutdown_request(request);return
  try:super().process_request(request,addr)
  except BaseException:self.slots.release();raise
 def process_request_thread(self,request,addr):
  try:super().process_request_thread(request,addr)
  finally:self.slots.release()

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--socket",required=True,type=Path)
 p.add_argument("--port",type=int,default=18482)
 p.add_argument("--secret-file",required=True,type=Path)
 p.add_argument("--require-client-ip",action="store_true",help="accept one direct socket IP only on the protected control ingress")
 a=p.parse_args()
 d=a.socket.parent.stat()
 if d.st_uid!=os.getuid() or d.st_mode&0o027 or a.socket.exists():
  p.error("Unix socket parent must be owner/private or group-searchable, and socket unused")
 if not 1024<=a.port<=65535 or a.port==10000:p.error("invalid private upstream port")
 with UnixGateway(str(a.socket),a.port,read_secret(a.secret_file),a.require_client_ip) as srv:
  a.socket.chmod(0o660)
  srv.serve_forever()
if __name__=="__main__":main()

