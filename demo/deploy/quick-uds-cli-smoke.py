#!/usr/bin/env python3
"""Run the real Quick CLI/broker behind the actual UDS/security Caddy candidate."""
import contextlib
import json
import os
from pathlib import Path
import re
import ssl
import socket
import subprocess
import sys
import time

DIR=Path(__file__).resolve().parent
sys.path.insert(0,str(DIR.parent.parent/"quick"))
import https_cli_smoke as fixture
from staging import STAGE_CONTROL, STAGE_PORT

@contextlib.contextmanager
def through_uds(binary,d,ask_port,relay_port,ingress,process_hook=None):
 sec=d/"secret";sec.write_text(ingress+"\n");sec.chmod(0o600)
 sock=d/"edge.sock"
 candidate=(DIR/"quick-individual-uds.Caddyfile").read_text()
 if STAGE_CONTROL=="dotnet.ddnsgeek.com":
  exact_apex=(DIR/"quick-apex-add.caddy").read_text()
  candidate += "\nhttps://dotnet.ddnsgeek.com:10443 {\n tls internal\n"+exact_apex+" respond 404\n}\n"
 candidate=candidate.replace(":10443 {",":10443 {\n bind 127.0.0.1")
 candidate=candidate.replace("/run/netunnel-quick/http.sock",str(sock))
 candidate=re.sub(r"issuer acme \{[^}]*\}","issuer internal",candidate)
 assert "acme-v02.api.letsencrypt.org" not in candidate
 opts="{\nadmin off\nskip_install_trust\nauto_https disable_redirects\non_demand_tls {\nask http://127.0.0.1:"+str(ask_port)+"/allow\n}\n}\n"
 cfile=d/"Caddyfile";cfile.write_text(opts+candidate)
 conf=json.loads(subprocess.check_output([binary,"adapt","--config",str(cfile),"--adapter","caddyfile"],stderr=subprocess.PIPE))
 conf["apps"]["tls"].setdefault("certificates",{})["automate"]=[STAGE_CONTROL]
 j=d/"config.json";j.write_text(json.dumps(conf))
 state=d/"local"
 env=dict(os.environ,XDG_DATA_HOME=str(state),XDG_CONFIG_HOME=str(d/"config"))
 ca=state/"caddy/pki/authorities/local/root.crt"
 def heard():
  if not ca.exists():return False
  try:
   with socket.create_connection(("127.0.0.1",STAGE_PORT),.5) as plain:
    with ssl.create_default_context(cafile=ca).wrap_socket(plain,server_hostname=STAGE_CONTROL):
     return True
  except OSError:return False
 with (d/"caddy.log").open("wb") as log, (d/"uds.log").open("wb") as ulog:
  bridge=subprocess.Popen([sys.executable,"-B",str(DIR/"quick-uds-ingress.py"),"--socket",str(sock),"--port",str(relay_port),"--secret-file",str(sec)],stdout=ulog,stderr=ulog)
  front=None
  try:
   fixture.available(STAGE_PORT); deadline=time.monotonic()+4
   while not sock.exists() and bridge.poll() is None and time.monotonic()<deadline:time.sleep(.1)
   if not sock.is_socket():raise AssertionError("UDS bridge failed")
   front=subprocess.Popen([binary,"run","--config",str(j)],stdout=log,stderr=log,env=env)
   if process_hook is not None:process_hook(front)
   until=time.monotonic()+8
   while not heard() and front.poll() is None and time.monotonic()<until:time.sleep(.1)
   if not heard():raise AssertionError("isolated TLS front failed")
   yield ca
  except BaseException:
   for file in ("caddy.log","uds.log"):
    print((d/file).read_text(errors="replace").replace(ingress,"<redacted>")[-8000:],file=sys.stderr)
   raise
  finally:
   for child in (front,bridge):
    if child is None:continue
    if child.poll() is None:child.terminate()
    try:child.wait(5)
    except subprocess.TimeoutExpired:child.kill();child.wait(5)

if __name__=="__main__":
 fixture.run_caddy=through_uds
 fixture.main()

