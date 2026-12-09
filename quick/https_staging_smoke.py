#!/usr/bin/env python3
"""Run a real, separate Caddy HTTPS + local CA staging rehearsal. No public DNS/ACME."""
import argparse
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from caddy_ask import Ask,Ledger
from client import Control,LoopbackTLS,forward
from relay import LOOP,Relay
from smoke import BODY,Origin,TARGET,send,serving
from staging import (QUICK_ROUTE,READY_PATH,STAGE_CLIENT_IP,STAGE_CONTROL,STAGE_CSP,STAGE_INGRESS,
                     STAGE_LEGACY_CONTROL,STAGE_PORT,STAGE_ZONE)

def available(p):
    try:
        with socket.create_connection((LOOP,p),.2):return True
    except OSError:return False

def wait_for(fn,process):
    end=time.monotonic()+6
    while time.monotonic()<end and process.poll() is None:
        if fn():return
        time.sleep(.06)
    raise ValueError("local Caddy did not become ready")

@contextlib.contextmanager
def run_caddy(binary,d,ask_port,relay_port,ingress,process_hook=None,strict_ip=False,fixture=None):
    config=d/"Caddyfile"
    private_peer=(f"header_up {STAGE_CLIENT_IP} {{http.request.remote.host}}" if strict_ip else "")
    common=f"""reverse_proxy 127.0.0.1:{relay_port} {{
        header_up {STAGE_INGRESS} "{ingress}"
        {private_peer}
    }}"""
    fixture_routes=""
    if fixture is not None:
        from fixture_policy import csp
        authority,root=fixture
        fixture_routes=f"""
    @fixture_page {{
        header Host {authority}
        method GET HEAD
        path /
    }}
    handle @fixture_page {{
        header Content-Security-Policy "{csp(authority)}"
        root * "{root}"
        rewrite * /test_page.html
        file_server
    }}
    @fixture_options {{
        header Host {authority}
        header Origin null
        header Access-Control-Request-Method POST
        header_regexp Access-Control-Request-Headers (?i)^content-type$
        method OPTIONS
        path /echo
    }}
    handle @fixture_options {{
        header Access-Control-Allow-Origin "null"
        header Access-Control-Allow-Methods "POST"
        header Access-Control-Allow-Headers "Content-Type"
        header Vary "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
        respond "" 204
    }}
    @fixture_get {{
        header Host {authority}
        header Origin null
        method GET
        path /ping /query /download
    }}
    handle @fixture_get {{
        header Access-Control-Allow-Origin "null"
        header Vary "Origin"
        {common}
    }}
    @fixture_post {{
        header Host {authority}
        header Origin null
        header Content-Type application/octet-stream
        method POST
        path /echo
    }}
    handle @fixture_post {{
        header Access-Control-Allow-Origin "null"
        header Vary "Origin"
        {common}
    }}
"""
    lc=f"""{{
    admin off
    auto_https disable_redirects
    skip_install_trust
    servers {{
        protocols h1 h2
    }}
    on_demand_tls {{
        ask http://127.0.0.1:{ask_port}/allow
    }}
}}
https://{STAGE_CONTROL}:{STAGE_PORT}, https://{STAGE_LEGACY_CONTROL}:{STAGE_PORT} {{
    bind 127.0.0.1
    tls internal
    {common}
}}
https://:{STAGE_PORT} {{
    bind 127.0.0.1
    tls {{
        issuer internal
        on_demand
    }}
    {fixture_routes}\n    @visitor header_regexp Host ^{QUICK_ROUTE}[.]dotnet[.]ddnsgeek[.]com:10443$
    handle @visitor {{
        {common}
    }}
    respond 421
}}
"""
    config.write_text(lc)
    state=d/"state"
    env=dict(os.environ,XDG_DATA_HOME=str(state),XDG_CONFIG_HOME=str(d/"config"))
    ca=state/"caddy/pki/authorities/local/root.crt"
    log=d/"caddy.log"
    try:
        with log.open("wb") as out:
            child=subprocess.Popen([binary,"run","--config",str(config),"--adapter","caddyfile"],
                                   stdout=out,stderr=subprocess.STDOUT,env=env)
            try:
                def ready():
                    if not ca.exists():return False
                    try:
                        c=ssl.create_default_context(cafile=ca)
                        for host in (STAGE_CONTROL,STAGE_LEGACY_CONTROL):
                            with socket.create_connection((LOOP,STAGE_PORT),.25) as r:
                                with c.wrap_socket(r,server_hostname=host) as secure:
                                    if set(secure.getpeercert()["subjectAltName"])!={("DNS",host)}:
                                        raise ValueError("Caddy did not present an exact control hostname certificate")
                        return True
                    except OSError:return False
                wait_for(ready,child)
                if process_hook:process_hook(child)
                yield ca
            finally:
                if child.poll() is None:child.terminate()
                try:child.wait(5)
                except subprocess.TimeoutExpired:child.kill();child.wait(5)
    except BaseException:
        print(log.read_text(errors="replace").replace(ingress,"<redacted>")[-8000:])
        raise

def https(cafile,host,path,method="GET",body=None,headers=None):
    conn=LoopbackTLS(host,STAGE_PORT,cafile)
    try:
        conn.request(method,path,body,headers or {})
        r=conn.getresponse()
        return r.status,r.read(),dict(r.getheaders())
    finally:conn.close()

class Fixture(Origin):
    def do_GET(self):
        if self.path!="/browser":
            return super().do_GET()
        page=b"""<!doctype html><title>Quick Lab</title><p id="marker">not-run</p>
        <script>
        let denied=false; try { document.cookie="would-set=1"; } catch(e) { denied=e.name==="SecurityError"; }
        document.getElementById("marker").textContent="QuickRendered: "+self.origin+" cookieDenied="+denied;
        </script>"""
        self.send_response(200);self.send_header("Content-Type","text/html")
        self.send_header("Content-Length",str(len(page)));self.end_headers();self.wfile.write(page)

def browser(binary,ca,host,work):
    # Pin exactly this test leaf's SPKI after independently verifying the local
    # CA and DNS name. No global trust store change or browser-wide TLS bypass.
    conf=ssl.create_default_context(cafile=ca)
    with socket.create_connection((LOOP,STAGE_PORT),3) as raw:
        with conf.wrap_socket(raw,server_hostname=host) as verified:
            leaf=verified.getpeercert(binary_form=True)
    pub=subprocess.check_output(["openssl","x509","-inform","DER","-noout","-pubkey"],input=leaf)
    der=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=pub)
    import hashlib
    pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
    done=subprocess.run([binary,"--headless","--disable-gpu","--no-first-run","--no-default-browser-check",
                         "--no-proxy-server","--disable-background-networking",f"--user-data-dir={work/'chromium'}",
                         f"--host-resolver-rules=MAP {host} 127.0.0.1",
                         f"--ignore-certificate-errors-spki-list={pin}",
                         "--dump-dom",f"https://{host}:{STAGE_PORT}/browser"],
                        capture_output=True,text=True,timeout=20)
    assert done.returncode==0 and '<p id="marker">QuickRendered: null cookieDenied=true</p>' in done.stdout,(
        done.stdout[-1500:],done.stderr[-1500:])
    print("PASS Chromium renders JavaScript with opaque origin and blocked document.cookie")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caddy",required=True)
    parser.add_argument("--chromium",help="optional headless CSP rendering proof")
    parser.add_argument("--strict-ip",action="store_true",help="verify strict direct-peer IP markers from real Caddy")
    a=parser.parse_args()
    if available(STAGE_PORT):raise SystemExit("localhost:10443 is already listening; refusing to alter it")
    with tempfile.TemporaryDirectory(prefix="quick-https-staging-") as work:
        d=Path(work)
        ledger=(Ledger(d/"ledger.sqlite3",cert_limit=20,cert_window_days=7) if a.strict_ip
                else Ledger(d/"ledger.sqlite3"))
        ingress=secrets.token_urlsafe(32)
        digest_key=secrets.token_bytes(32) if a.strict_ip else None
        with serving(Relay(0,ttl=20,ledger=ledger,stage_secret=ingress,ip_key=digest_key,max_active=2)) as relay, \
             serving(Ask(0,relay,STAGE_ZONE)) as ask, \
             serving(http.server.ThreadingHTTPServer((LOOP,0),Fixture)) as origin, \
             run_caddy(a.caddy,d,ask.server_port,relay.server_port,ingress,strict_ip=a.strict_ip) as ca:
            p=origin.server_port
            duplicates=(f"POST /v1/enroll HTTP/1.1\r\nHost: {STAGE_CONTROL}:{STAGE_PORT}\r\n"
                        f"Host: {STAGE_LEGACY_CONTROL}:{STAGE_PORT}\r\n{STAGE_INGRESS}: {ingress}\r\n"
                        "Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").encode()
            with socket.create_connection((LOOP,relay.server_port),2) as raw:
                raw.sendall(duplicates)
                assert b" 400 " in raw.recv(100).splitlines()[0],"broker accepted duplicate control Host"
            assert https(ca,STAGE_LEGACY_CONTROL,"/v1/enroll","POST",b"{}",
                         {"Content-Type":"application/json","Origin":"https://browser.example"})[0]==403
            print("PASS exact apex and legacy TLS certificates; duplicate authority rejected; alias boundary live")
            assert send(relay.server_port,f"{STAGE_CONTROL}:{STAGE_PORT}","/v1/enroll",b"{}","POST",
                        **{"Content-Type":"application/json"})[0]==403
            bad=Control(stage=True,lab_port=STAGE_PORT,lab_ca=ca)
            bad.conn._context=ssl.create_default_context()
            try:
                try:bad.enrollment()
                except ssl.SSLCertVerificationError:pass
                else:raise AssertionError("untrusted Caddy root unexpectedly accepted")
            finally:bad.close()
            ctl=Control(stage=True,lab_port=STAGE_PORT,lab_ca=ca)
            lease=ctl.enrollment(local_port=p,nickname="demo");route,token,ttl,url=lease
            assert route=="qt-demo"
            guest=route+"."+STAGE_ZONE
            assert url==f"https://{guest}:{STAGE_PORT}/"
            errors=queue.Queue()
            stop=threading.Event()
            def work_loop():
                try:forward(ctl,p,route,token,ttl,stop_event=stop)
                except BaseException as e:errors.put(e)
                finally:ctl.close()
            worker=threading.Thread(target=work_loop,daemon=True);worker.start()
            try:
                wait_deadline=time.monotonic()+5
                while True:
                    if https(ca,guest,READY_PATH)[0]==200:break
                    assert time.monotonic()<wait_deadline
                    time.sleep(.05)
                st,raw,h=https(ca,guest,TARGET,"POST",BODY,headers={"Content-Type":"application/octet-stream",
                            "Cookie":"redacted=secret","Authorization":"Bearer visitor",
                            STAGE_INGRESS:"spoofed"})
                assert st==200,(st,raw)
                got=json.loads(raw)
                assert (got["target"],got["body"],got["auth"],got["cookie"],got["host"])==(
                    TARGET,BODY.hex(),None,None,f"localhost:{p}"),got
                assert h["Content-Security-Policy"]==STAGE_CSP and "Set-Cookie" not in h
                print("PASS Caddy local CA HTTPS exact guest cert, literal query and binary POST; cookie/auth stripped")
                assert https(ca,guest,"/v1/poll","POST",b"",headers={"X-Quick-Route":route,
                                                                   "Authorization":"Bearer "+token})[0]==404
                assert https(ca,STAGE_CONTROL,"/browser")[0]==405
                assert https(ca,STAGE_CONTROL,"/v1/enroll","POST",b"{}",
                             {"Origin":f"https://{guest}:{STAGE_PORT}","Content-Type":"application/json"})[0]==403
                second=Control(stage=True,lab_port=STAGE_PORT,lab_ca=ca)
                second.close()
                second.host=STAGE_LEGACY_CONTROL
                second.conn=LoopbackTLS(STAGE_LEGACY_CONTROL,STAGE_PORT,ca)
                try:
                    oldroute,_,_,oldurl=second.enrollment(local_port=p,nickname="demo")
                    assert oldroute=="qt-demo-2" and oldurl==f"https://qt-demo-2.{STAGE_ZONE}:{STAGE_PORT}/"
                finally:second.close()
                assert https(ca,STAGE_CONTROL,"/v1/enroll","POST",b"{}",
                             {"Content-Type":"application/json","X-Forwarded-For":"198.51.100.8",
                              STAGE_CLIENT_IP:"198.51.100.8"})[0]==429
                print("PASS guest/control isolation and aggregate quotas survive forwarded-IP spoofing")
                if a.strict_ip:
                    with ledger.connection() as conn:
                        assert conn.execute("SELECT count(DISTINCT client_key),count(*) FROM signup_ip").fetchone()==(1,2)
                    print("PASS Caddy peer marker overrides both invented IP headers; two grants charged to one authenticated source")
                if a.chromium:browser(a.chromium,ca,guest,d)
                with relay.lock:
                    relay.leases[route].deadline=time.monotonic()-1
                assert https(ca,guest,"/")[0]==404
                print("PASS expired route denied even with cached guest certificate")
                if not errors.empty():raise errors.get()
            finally:
                stop.set();worker.join(3)
                assert not worker.is_alive()
    assert not available(STAGE_PORT),"Caddy lab listener survived"
    print("PASS HTTPS staging rehearsal; no public DNS, CA, or listeners used")

if __name__=="__main__":main()
