#!/usr/bin/env python3
"""No-Caddy HTTPS proof, with local fixture, disposable trust and real Netunnel TCP."""
import argparse
from contextlib import contextmanager,suppress
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[2]
EDGE=ROOT/'deploy/direct/terminate.py'
sys.path.insert(0,str(ROOT/'tests'))
from fixture import HTTPOrigin
CLI=ROOT/'netunnel'
HOST='direct.example.test'
TARGETS=(
    '/p%2Fa?semi=a;b&reserved=what?/inside&comma=a,b',
    '/keep/%2f?a=%2b%2B&d=two&d=one&empty=&inserted=1%3ba%3Bz',
    '/x?mix=ab%40cd+ef&flag',
)
def cmd(*a,**kwargs):
    return subprocess.run([str(x) for x in a],check=True,timeout=25,**kwargs)

@contextmanager
def managed(args,log):
    with open(log,'wb') as out:
        proc=subprocess.Popen([str(x) for x in args],stdout=out,stderr=subprocess.STDOUT,
                              start_new_session=True,cwd=ROOT)
        try: yield proc
        finally:
            with suppress(ProcessLookupError):os.killpg(proc.pid,signal.SIGTERM)
            try:proc.wait(3)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):os.killpg(proc.pid,signal.SIGKILL)
                proc.wait(3)

def free_ports(n):
    sockets=[socket.socket() for _ in range(n)]
    try:
        for s in sockets:s.bind(('127.0.0.1',0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:s.close()

def wait_for(fn,label,*children):
    until=time.monotonic()+12
    while time.monotonic()<until:
        if any(x.poll() is not None for x in children): break
        if fn():return
        time.sleep(.12)
    raise RuntimeError(f'{label} not ready')

def reachable(port):
    with suppress(OSError):
        with socket.create_connection(('127.0.0.1',port),.2):return True
    return False

class Handler(HTTPOrigin):
    protocol_version='HTTP/1.1'
    def log_message(self,*_):pass
    def do_GET(self):
        host=self.headers.get('Host','').partition(':')[0]
        target=self.raw_requestline.split()[1].decode('ascii')
        use_tls=isinstance(self.connection,ssl.SSLSocket)
        if host!=HOST:
            payload=b'dedicated host does not match'
            self.send_response(421)
        else:
            if self.url_probe(): return
            payload=json.dumps({'target':target,'tls_at_application':use_tls}).encode()
            self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)

@contextmanager
def origin(with_tls,cert,key):
    listener=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    if with_tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(['http/1.1']);ctx.load_cert_chain(cert,key)
        listener.socket=ctx.wrap_socket(listener.socket,server_side=True)
    th=threading.Thread(target=listener.serve_forever,daemon=True);th.start()
    try:yield listener.server_port
    finally:listener.shutdown();listener.server_close();th.join()

def curl(p,ca,target,hostname=HOST,host_override=None):
    args=['curl','--disable','--silent','--show-error','--noproxy','*','--max-time','3',
          '--http1.1','--cacert',ca,'--resolve',f'{hostname}:{p}:127.0.0.1',
          '--request-target',target,'--write-out','\n%{http_version} %{http_code} %{ssl_verify_result}']
    if host_override:args+=['--header','Host: '+host_override]
    return subprocess.run([*map(str,args),f'https://{hostname}:{p}/'],
                          capture_output=True,text=True,timeout=4)

def verify_req(got,target,tls_at_origin):
    raw,fields=got.stdout.rsplit('\n',1)
    assert got.returncode==0 and fields=='1.1 200 0',(got.returncode,fields)
    assert json.loads(raw)=={'target':target,'tls_at_application':tls_at_origin},raw

def make_cert(d):
    ca=d/'ca.pem';cak=d/'ca.key';key=d/'leaf.key';req=d/'server.csr';crt=d/'leaf.pem'; ext=d/'ext'
    q=dict(stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    opt=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-noenc','-sha256']
    cmd('openssl','req','-new','-x509',*opt,'-days','2','-keyout',cak,'-out',ca,
        '-subj','/CN=Netunnel direct lab CA','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign',**q)
    cmd('openssl','req','-new',*opt,'-keyout',key,'-out',req,'-subj','/CN=Netunnel direct test',**q)
    ext.write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n')
    cmd('openssl','x509','-req','-sha256','-in',req,'-CA',ca,'-CAkey',cak,'-days','1','-out',crt,
        '-extfile',ext,**q)
    return ca,crt,key

def one(d,ca,cert,key,tls_origin):
    control,hp,tcp,outer=free_ports(4); profile=d/'issued'
    d.mkdir()
    with origin(tls_origin,cert,key) as port:
        cmd(CLI,'init','--domain','example.test','--name','direct','--output',profile,
            '--gateway','127.0.0.1','--port',control,'--http-port',hp,'--tcp-port',tcp,
            '--tcp-target',port, stdout=subprocess.DEVNULL)
        with managed([CLI,'server','--config',profile/'edge/profile.json'],d/'relay.log') as relay:
            wait_for(lambda:reachable(control),'relay',relay)
            with managed([CLI,'client','--config',profile/'client/profile.json','--name','direct'],d/'client.log') as client:
                sub='end-to-end TLS passthrough' if tls_origin else 'edge-only TLS with raw HTTP backend'
                if tls_origin:
                    wait_for(lambda:curl(tcp,ca,'/ready').returncode==0,'application',relay,client)
                    p=tcp
                    assert_request(p,ca,tls_origin,sub)
                else:
                    listen=[sys.executable,'-B',EDGE,'--listen','127.0.0.1','--port',outer,
                            '--host',HOST,'--backend-port',tcp,'--ca-file',ca,'--cert',cert,'--key',key]
                    cmd(*listen,'--check')
                    wrong_args=[str(x) if x!=HOST else 'unassigned.example.test' for x in listen]
                    invalid=subprocess.run([*wrong_args,'--check'],capture_output=True,timeout=10)
                    assert invalid.returncode!=0,'edge certificate check permitted unassigned host'
                    with managed(listen,d/'direct.log') as direct:
                        wait_for(lambda:curl(outer,ca,'/ready').returncode==0,'TLS terminator',relay,client,direct)
                        assert_request(outer,ca,tls_origin,sub)
    assert not any(reachable(p) for p in (control,hp,tcp,outer)), 'one of the isolated listeners survived'

def assert_request(p,ca,tls_origin,sub):
    for target in TARGETS: verify_req(curl(p,ca,target),target,tls_origin)
    wrong=curl(p,ca,'/',hostname='unassigned.example.test')
    assert wrong.returncode==60,'client accepted wrong TLS name'
    wrong=curl(p,ca,'/',host_override='unassigned.example.test')
    assert wrong.stdout.endswith('1.1 421 0'),'dedicated origin accepted wrong Host'
    print(f'PASS {sub}: verified HTTPS/1.1, {len(TARGETS)} supplemental exact raw targets, wrong TLS name and wrong HTTP Host rejected',flush=True)
    cmd(sys.executable,'-B',ROOT/'tests/smoke.py','urls',f'https://{HOST}:{p}/',
        '--protocol','1.1','--cacert',ca,'--resolve',f'{HOST}:{p}:127.0.0.1')

def h2(d,ca,cert,key):
    d.mkdir()
    control,http,tcp=free_ports(3); profile=d/'issued'; log=d/'h2-origin.log'
    with managed(['node',ROOT/'deploy/direct/origin-h2.cjs',cert,key,HOST],log) as app:
        wait_for(lambda:bool(log.read_text().strip()),'h2 origin',app)
        port=int(log.read_text().splitlines()[0])
        cmd(CLI,'init','--domain','example.test','--name','direct','--output',profile,
            '--gateway','127.0.0.1','--port',control,'--http-port',http,'--tcp-port',tcp,
            '--tcp-target',port,stdout=subprocess.DEVNULL)
        with managed([CLI,'server','--config',profile/'edge/profile.json'],d/'relay.log') as relay:
            wait_for(lambda:reachable(control),'relay',relay,app)
            with managed([CLI,'client','--config',profile/'client/profile.json','--name','direct'],d/'client.log') as client:
                wait_for(lambda:reachable(tcp),'TCP carrier',relay,client,app)
                time.sleep(.35)
                cmd(sys.executable,'-B',ROOT/'tests/smoke.py','urls',f'https://{HOST}:{tcp}/',
                    '--protocol','2','--cacert',ca,'--resolve',f'{HOST}:{tcp}:127.0.0.1')
    assert not any(reachable(q) for q in (control,http,tcp)), 'an isolated h2 lab listener survived'
    print('PASS verified end-to-end TLS ALPN HTTP/2 over raw Netunnel TCP (no Caddy)',flush=True)

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--h2',action='store_true',help='also test H2 at a Node standard-library origin')
    args=cli.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='netunnel-direct-') as td:
        d=Path(td); ca,crt,key=make_cert(d)
        try:
            one(d/'passthrough',ca,crt,key,True)
            one(d/'edge',ca,crt,key,False)
            if args.h2:h2(d/'h2',ca,crt,key)
        except BaseException:
            for log in d.glob('*/*.log'):
                print(log.name,log.read_text(errors='replace')[-2000:],file=sys.stderr)
            raise
    print('PASS no-Caddy HTTPS integration; zero test listeners remain')

if __name__=='__main__':main()
