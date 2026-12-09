#!/usr/bin/env python3
"""Caddy-to-Quick ingress adapter. A permission-restricted UDS, no public TCP."""
import argparse
import ipaddress
from http.client import HTTPConnection, HTTPException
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
RESPONSE=("Content-Type","Cache-Control","X-Content-Type-Options","Content-Security-Policy","Referrer-Policy","Retry-After")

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
  if (len(length)>1 or self.headers.get("Transfer-Encoding") or length and
      (not re.fullmatch(r"[0-9]{1,7}",length[0]) or int(length[0])>LIMIT)):return self.problem(413)
  n=int(length[0]) if length else 0
  if n and self.command!="POST":return self.problem(400)
  h={"Host":host,"Content-Length":str(n),"X-Netunnel-Quick-Ingress":self.server.secret}
  for k in ("Content-Type","Origin"):
   if self.headers.get(k) is not None:h[k]=self.headers[k]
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
   data=self.rfile.read(n)
   if len(data)!=n:return self.problem(400)
   peer.request(self.command,target,body=data,headers=h)
   response=peer.getresponse()
   body=response.read(LIMIT+1)
   if len(body)>LIMIT:return self.problem(502)
  except (OSError,HTTPException,ValueError):return self.problem(502)
  finally:peer.close()
  self.send_response(response.status)
  for k in RESPONSE:
   v=response.getheader(k)
   if v and "\r" not in v and "\n" not in v:self.send_header(k,v)
  head_length=response.getheader("Content-Length")
  self.send_header("Content-Length",head_length if self.command=="HEAD" and head_length and head_length.isdecimal() else str(len(body)))
  self.end_headers()
  if self.command!="HEAD":
   try:self.wfile.write(body)
   except OSError:pass
 do_GET=do_HEAD=do_POST=go

class UnixGateway(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
 daemon_threads=True
 def __init__(self,path,upstream,secret,require_client_ip=False):
  self.upstream=upstream;self.secret=secret;self.require_client_ip=require_client_ip;self.slots=threading.BoundedSemaphore(24)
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

