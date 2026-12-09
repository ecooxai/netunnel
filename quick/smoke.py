#!/usr/bin/env python3
"""Offline integration test; both relay and harmless origins hard-bind loopback."""
import contextlib
import http.client
import http.server
import json
import re
import secrets
import select
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from client import rpc
from relay import ENROLL,LOOP,MAX_REQ,MAX_RESP,MAX_SESSIONS,Relay,ZONE

ROOT=Path(__file__).resolve().parent
TARGET="/x%2f?a=x;y&twice=2&twice=1"
BODY=b"\x00quick\n\xffrelay"

class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_GET(self):self.do_POST()
    def do_POST(self):
        data=self.rfile.read(int(self.headers.get("Content-Length","0")))
        if self.path=="/large":
            answer=b"a"*(MAX_RESP+1)
        else:
            answer=json.dumps({"method":self.command,"target":self.raw_requestline.split(b" ")[1].decode(),
                               "body":data.hex(),"auth":self.headers.get("Authorization"),
                               "cookie":self.headers.get("Cookie"),"host":self.headers.get("Host")}).encode()
        self.send_response(200);self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(answer)))
        self.send_header("Set-Cookie","no=forward")
        self.end_headers()
        with contextlib.suppress(OSError):self.wfile.write(answer)

@contextlib.contextmanager
def serving(service):
    with service:
        worker=threading.Thread(target=service.serve_forever,daemon=True)
        worker.start()
        try:yield service
        finally:service.shutdown();worker.join(2)

def send(p,h,target,body=None,method="GET",**headers):
    conn=http.client.HTTPConnection(LOOP,p,timeout=6)
    try:
        conn.request(method,target,body,{"Host":h,**headers})
        r=conn.getresponse()
        return r.status,r.read(),dict(r.getheaders())
    finally:conn.close()

def main():
    with serving(Relay(0,ttl=6)) as relay, serving(http.server.ThreadingHTTPServer((LOOP,0),Origin)) as origin:
        p=relay.server_port;o=origin.server_port
        rejected=subprocess.run([sys.executable,"-B",ROOT/"client.py","--local-port","10000","--server-port",str(p)],
                                capture_output=True,timeout=3)
        assert rejected.returncode!=0 and b"reserved" in rejected.stderr
        with tempfile.TemporaryDirectory() as td:
            child=subprocess.Popen([sys.executable,"-B",ROOT/"client.py","--local-port",str(o),
                                    "--server-port",str(p)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                   text=True,env={"PATH":td})
            try:
                assert select.select([child.stdout],[],[],5)[0],"client did not enroll"
                line=child.stdout.readline()
                found=re.fullmatch(rf"http://(qt-[0-9a-f]{{32}})\.quick\.localhost:{p}/ \(local lab; expires in 6s\)\n",line)
                assert found,line
                route=found.group(1);host=route+"."+ZONE
                st,raw,headers=send(p,host,TARGET,BODY,"POST",
                                    Authorization="Bearer visitor-secret",
                                    Cookie="visitor=secret",
                                    **{"Content-Type":"application/octet-stream"})
                assert st==200,(st,raw)
                assert json.loads(raw)=={"method":"POST","target":TARGET,"body":BODY.hex(),
                                         "auth":None,"cookie":None,"host":f"localhost:{o}"}
                assert "Set-Cookie" not in headers and headers["Referrer-Policy"]=="no-referrer"
                print("PASS single-command anonymous random host, exact request target and POST bytes; no SSH or visitor credentials forwarded")
                assert send(p,host,"/large")[0]==502
                assert send(p,host,"/",b"X"*(MAX_REQ+1),"POST")[0]==413
                assert send(p,host,"http://example.invalid/")[0]==400
                assert send(p,host,"//example.invalid/")[0]==400
                assert send(p,host,"/",method="CONNECT")[0]==501
                assert send(p,"rubytest.dotnet.ddnsgeek.com","/")[0]==404
                assert send(p,host,"/v1/enroll",b"{}","POST")[0]==404
                assert send(p,ENROLL,"/v1/enroll",b'{"name":"x"}',"POST",**{"Content-Type":"application/json"})[0]==413
                assert send(p,ENROLL,"/v1/enroll",b"{}","POST",Origin="https://outside.example")[0]==403
                assert rpc(p,"poll",route=route)[0]==401
                assert rpc(p,"poll",route=route,token=secrets.token_urlsafe(32))[0]==401
                st,raw=rpc(p,"enroll",b"{}")
                assert st==201
                other=json.loads(raw)
                assert other["route"]!=route
                assert rpc(p,"poll",route=route,token=other["token"])[0]==401
                assert rpc(p,"reply",b"{}",route=route,token=other["token"])[0]==401
                assert rpc(p,"poll",route=other["route"],token=other["token"])[0]==204
                assert send(p,host,"/still-owned")[0]==200
                assert send(p,ENROLL,"/v1/enroll",b"{}","POST",**{"Content-Type":"application/json","X-Forwarded-For":"198.51.100.1"})[0]==429
                print("PASS limits, operation allowlist, no system hostname, token isolates leases, cannot spoof quota source")
                time.sleep(6)
                assert send(p,host,"/")[0]==404
                assert rpc(p,"poll",route=other["route"],token=other["token"])[0]==410
                print("PASS expiry revokes both visitor route and client token")
            finally:
                if child.poll() is None:child.terminate()
                try:child.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill();child.communicate(timeout=5)
    with Relay(0) as direct:
        assigned=[direct.enroll(f"peer-{i}") for i in range(MAX_SESSIONS)]
        assert all(assigned) and len({x["route"] for x in assigned})==MAX_SESSIONS
        assert direct.enroll("extra") is None
        first,second=(x["route"] for x in assigned[:2])
        with direct.lock:
            now=time.monotonic()
            direct.leases[first].deadline=now-1
            direct.cleanup(now)
            assert first not in direct.leases and second in direct.leases
        print("PASS global active cap and independent lease expiry in broker; no listeners left after cleanup")

if __name__=="__main__": main()
