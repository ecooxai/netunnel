#!/usr/bin/env python3
"""Verify stock Caddy socket address replacement, and strict UDS normalization."""
import contextlib,http.client,http.server,json,os,re,secrets,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
HOST="t.dotnet.ddnsgeek.com"
H="X-Netunnel-Quick-Client-IP"
FORGED="198.51.100.11"
with tempfile.TemporaryDirectory(prefix="netunnel-ip-caddy-smoke-") as tmp:
 d=Path(tmp);token=secrets.token_urlsafe(32);secret=d/"secret";secret.write_text(token+"\n");secret.chmod(0o600)
 uds=d/"http.sock"
 class Capture(http.server.BaseHTTPRequestHandler):
  def do_POST(self):
   n=int(self.headers.get("Content-Length","0"))
   assert n<512;self.rfile.read(n)
   direct=self.headers.get_all(H,[])
   assert self.headers.get("X-Netunnel-Quick-Ingress")==token
   val=json.dumps(direct).encode()
   self.send_response(200);self.send_header("Content-Length",str(len(val)));self.end_headers();self.wfile.write(val)
  def log_message(self,*_):pass
 with contextlib.ExitStack() as cleanup:
  sink=http.server.ThreadingHTTPServer(("127.0.0.1",0),Capture)
  cleanup.callback(sink.server_close)
  threading.Thread(target=sink.serve_forever,daemon=True).start();cleanup.callback(sink.shutdown)
  with socket.socket() as reserve:
   reserve.bind(("127.0.0.1",0));p=reserve.getsockname()[1]
  conf=d/"Caddyfile";conf.write_text(f'''{{
 admin off
 auto_https disable_redirects
 skip_install_trust
}}
https://{HOST}:{p} {{
 bind 127.0.0.1
 tls internal
 reverse_proxy unix/{uds} {{
  header_up {H} {{http.request.remote.host}}
 }}
}}
''')
  def run(args,label):
   file=cleanup.enter_context((d/f"{label}.log").open("wb"))
   proc=subprocess.Popen(args,stdout=file,stderr=file,
      env=dict(os.environ,XDG_DATA_HOME=str(d),XDG_CONFIG_HOME=str(d/"config")))
   def stop():
    if proc.poll() is None:
     proc.terminate()
     try:proc.wait(3)
     except subprocess.TimeoutExpired:proc.kill();proc.wait(3)
   cleanup.callback(stop);return proc
  run([sys.executable,"-B",str(HERE/"quick-uds-ingress.py"),"--socket",str(uds),
       "--port",str(sink.server_port),"--secret-file",str(secret),"--require-client-ip"],"uds")
  run([sys.argv[1],"run","--adapter","caddyfile","--config",str(conf)],"caddy")
  ca=d/"caddy/pki/authorities/local/root.crt"
  def incoming(peer):
   got=subprocess.run(["curl","--disable","--noproxy","*","-fsS","--max-time","2",
    "--interface",peer,"--cacert",str(ca),"--resolve",f"{HOST}:{p}:127.0.0.1","-X","POST",
    "-H",f"Host: {HOST}:10443","-H",f"{H}: {FORGED}","-H",f"{H}: 198.51.100.12",
    "-H","X-Forwarded-For: 198.51.100.13","-H","Forwarded: for=198.51.100.14",
    f"https://{HOST}:{p}/v1/enroll"],capture_output=True,timeout=4)
   if got.returncode:raise ValueError(got.stderr)
   return json.loads(got.stdout)
  end=time.monotonic()+8
  while True:
   try:x=incoming("127.0.0.1");break
   except (ValueError,subprocess.TimeoutExpired):
    if time.monotonic()>end:
     raise RuntimeError("isolated Caddy/UDS probe timed out")
    time.sleep(.15)
  assert x==["127.0.0.1"]
  assert incoming("127.0.0.2")==["127.0.0.2"]
  class UDS(http.client.HTTPConnection):
   def connect(self):
    self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    self.sock.settimeout(3);self.sock.connect(str(uds))
  def direct(values):
   c=UDS("unused",timeout=3)
   try:
    c.putrequest("POST","/v1/enroll",skip_host=True)
    c.putheader("Host",HOST+":10443")
    for v in values:c.putheader(H,v)
    c.putheader("Content-Length","0");c.endheaders()
    r=c.getresponse();return r.status,r.read()
   finally:c.close()
  for vals in ([],["127.0.0.1","127.0.0.2"],["127.0.0.1:12"],["::1%lo"],["127.0.0.1, 127.0.0.2"],["0.0.0.0"]):
   assert direct(vals)[0]==403,vals
  assert direct(["::ffff:192.0.2.1"])[1]==b'["192.0.2.1"]'
  assert direct(["2001:0db8:0000:0:0:0::2"])[1]==b'["2001:db8::2"]'
  print("PASS native Caddy replaced duplicate spoof/XFF with real two socket IPs; strict UDS rejected malformed/missing/ambiguous; IPv6 normalization correct.")
