"""Normal loopback staging HTTPS with the candidate's actual private ingress adapter."""
import contextlib,importlib.util,os,time,ssl,socket,subprocess
from pathlib import Path
from staging import STAGE_PORT,STAGE_CONTROL,STAGE_LEGACY_CONTROL,STAGE_ZONE,STAGE_CLIENT_IP
from smoke import serving
@contextlib.contextmanager
def run_edge(repo,exe,folder,ask_port,relay_port,secret):
 spec=importlib.util.spec_from_file_location("candidate_quick_uds",repo/"demo/deploy/quick-uds-ingress.py")
 mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
 uds=folder/'q.sock';f=folder/'Caddyfile'
 f.write_text(f'''{{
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
 reverse_proxy unix/{uds} {{
  header_up {STAGE_CLIENT_IP} {{http.request.remote.host}}
 }}
}}
https://:{STAGE_PORT} {{
 bind 127.0.0.1
 tls {{
  issuer internal
  on_demand
 }}
 reverse_proxy unix/{uds}
}}
''')
 state=folder/'caddydata';ca=state/'caddy/pki/authorities/local/root.crt'
 with serving(mod.UnixGateway(str(uds),relay_port,secret,True)),(folder/'edge.log').open('w') as log:
  uds.chmod(0o600)
  proc=subprocess.Popen([exe,'run','--config',str(f),'--adapter','caddyfile'],env={**os.environ,'XDG_DATA_HOME':str(state),'XDG_CONFIG_HOME':str(folder/'cfg')},stdout=log,stderr=subprocess.STDOUT)
  try:
   for _ in range(100):
    try:
     if proc.poll() is not None:raise RuntimeError('local Caddy exited')
     ctx=ssl.create_default_context(cafile=ca)
     with socket.create_connection(('127.0.0.1',STAGE_PORT),.4) as sock:
      with ctx.wrap_socket(sock,server_hostname=STAGE_CONTROL):pass
     break
    except (FileNotFoundError,OSError):time.sleep(.07)
   else:raise RuntimeError('could not reach normal TLS Caddy')
   yield ca
  finally:
   proc.terminate()
   try:proc.wait(3)
   except subprocess.TimeoutExpired:proc.kill();proc.wait()
