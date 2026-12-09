#!/usr/bin/env python3
"""Create short-lived loopback services; exercise real frp TLS, auth and route policy."""
import contextlib, json, os, runpy, signal, socket, ssl, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import threading
ROOT=Path(__file__).resolve().parents[1]; CLI=ROOT/'netunnel'
MODULE=runpy.run_path(str(CLI)); BIN=MODULE['BIN']
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0));return s.getsockname()[1]
def check(flag,label):
    if not flag: raise AssertionError(label)
    print('PASS '+label,flush=True)
def dial(port):
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=.2): return True
    except OSError: return False
def until(fn):
    until=time.monotonic()+8
    while time.monotonic()<until:
        if fn():return True
        time.sleep(.06)
    return False
@contextlib.contextmanager
def proc(args,log,env=None):
    with log.open('w') as f:
        child=subprocess.Popen(list(map(str,args)),stdout=f,stderr=subprocess.STDOUT,start_new_session=True,env=env)
        try: yield child
        finally:
            with contextlib.suppress(ProcessLookupError): os.killpg(child.pid,signal.SIGTERM)
            try: child.wait(3)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError): os.killpg(child.pid,signal.SIGKILL)
                child.wait()
def req(port,host):
    r=urllib.request.Request('http://127.0.0.1:%d/'%port,headers={'Host':host})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r,timeout=1) as resp: return resp.status,resp.read(100)
    except urllib.error.HTTPError as e: return e.code,b''
    except OSError: return -1,b''
def main():
    os.umask(0o077)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_): pass
        def do_GET(self):
            self.send_response(200);self.end_headers();self.wfile.write(b'netunnel-fixture')
    service=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=service.serve_forever,daemon=True).start()
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td); root=tmp/'issued'; control=free(); http=free(); allowedraw=free(); deniedraw=free()
        subprocess.run([str(CLI),'init','--name','qa','--domain','example.test','--output',str(root),'--gateway','127.0.0.1','--port',str(control),'--http-port',str(http),'--http-target',str(service.server_port),'--tcp-port',str(allowedraw),'--tcp-target',str(service.server_port)],check=True)
        edge=root/'edge'; client=root/'client'; profile=json.loads((client/'profile.json').read_text())
        base=MODULE['makecfg'](profile,client,False)
        missing=subprocess.run([CLI,'client','--config',client/'profile.json'],
                               capture_output=True,text=True,timeout=5)
        check(missing.returncode!=0 and '--name is required' in missing.stderr,
              'omitted name rejected for multiple routes')
        single=tmp/'single'; dns_control=free(); dns_http=free()
        subprocess.run([str(CLI),'init','--name','simple','--domain','example.test','--output',str(single),
                        '--gateway','localhost','--port',str(dns_control),'--http-port',str(dns_http),
                        '--http-target',str(service.server_port)],check=True)
        single_cli=[CLI,'client','--config',single/'client/profile.json']
        wrong=subprocess.run([*single_cli,'--name','wrong'],capture_output=True,text=True,timeout=5)
        check(wrong.returncode!=0 and 'does not match' in wrong.stderr,'single-route profile rejects an explicit wrong name')
        minimal_path=tmp/'path';minimal_path.mkdir();(minimal_path/'python3').symlink_to(sys.executable)
        direct_env=dict(os.environ,PATH=str(minimal_path))
        def check_rejection(config,pattern,label):
            cfg=tmp/'try.toml'; cfg.write_text(config)
            log=tmp/'attempt.log'
            with proc([BIN/'frpc','-c',cfg],log):
                if not until(lambda: pattern.lower() in log.read_text(errors='replace').lower()):
                    print(log.read_text(errors='replace')[-2500:]);raise AssertionError(label)
                check(True,label)
        try:
            with proc([CLI,'server','--config',edge/'profile.json'],tmp/'edge.log'):
                check(until(lambda: dial(control)),'server on loopback')
                check_rejection(base.replace(profile['token'],'0'*64),'login to the server failed','invalid token rejected before registration')
                with proc([CLI,'client','--config',client/'profile.json','--name','qa'],tmp/'client.log'):
                    check(until(lambda:req(http,'qa.example.test')==(200,b'netunnel-fixture')),'exact assigned host reaches actual fixture')
                    check(req(http,'other.example.test')[0]==404,'unassigned Host returns 404')
                check_rejection(base.replace('qa.example.test','other.example.test'),'error','valid client denied other hostname')
                check_rejection(base.replace('remotePort = '+str(profile['routes']['tcp']['wire_port']),'remotePort = '+str(deniedraw)),'error','valid client denied out-of-lease raw port')
                check(not dial(deniedraw),'unreserved raw port did not listen')
                check_rejection(base.replace('transport.tls.serverName = "127.0.0.1"','transport.tls.serverName = "other.example.test"'),'certificate','bad server identity rejected')
                bad='\n'.join(ln for ln in base.splitlines() if not any(k in ln for k in ('transport.tls.certFile','transport.tls.keyFile')))
                check_rejection(bad,'login to the server failed','client without certificate fails')
            with proc([CLI,'server','--config',single/'edge/profile.json'],tmp/'single-edge.log'):
                check(until(lambda:dial(dns_control)),'single-route DNS/SAN relay ready')
                with proc(single_cli,tmp/'single-client.log',env=direct_env):
                    check(until(lambda:req(dns_http,'simple.example.test')==(200,b'netunnel-fixture')),
                          'single-route CLI infers provisioned name and connects over verified DNS mTLS with no SSH executable')
                    check(req(dns_http,'other.example.test')[0]==404,'single-route inferred client keeps exact Host policy')
        except BaseException:
            for f in ('edge.log','client.log','single-edge.log','single-client.log'):
                if (tmp/f).exists(): print(f,(tmp/f).read_text(errors='replace')[-2000:])
            raise
        finally: service.shutdown();service.server_close()
if __name__=='__main__': main()
