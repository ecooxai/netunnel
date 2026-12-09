#!/usr/bin/env python3
"""Fifteen active leases under real loopback Caddy + strict UDS, private throwaway TLS only."""
import base64,concurrent.futures as futures,contextlib,http.client,json,os,re,secrets,socket,sqlite3,ssl,subprocess,sys,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
HOST="t.dotnet.ddnsgeek.com"; ZONE="dotnet.ddnsgeek.com"; PORT=25443
ROUTE="/__netunnel_quick_ready"; COUNT=15
PEER="X-Netunnel-Quick-Client-IP"; OWNER="X-Netunnel-Quick-Owner"
d=Path(os.environ["RUNTIME_DIRECTORY"])
assert d.name=="netunnel-concurrent-dryproof"
sec=d/"ingress"; key=d/"ipkey"; db=d/"ledger.sqlite3"; sock=d/"http.sock"
for p in sec,key:
 p.write_text(secrets.token_urlsafe(32)+"\n");p.chmod(0o600)
def free_port(p):
 with socket.socket() as s:s.bind(("127.0.0.1",p))
for port in (28582,28583,PORT):free_port(port)
config=d/"Caddyfile"
config.write_text(f'''{{
 admin off
 auto_https disable_redirects
 skip_install_trust
 on_demand_tls {{
  ask http://127.0.0.1:28583/allow
 }}
}}
https://{HOST}:{PORT} {{
 bind 127.0.0.1
 tls internal
 @ctl {{
  method POST
  path /v1/enroll /v1/poll /v1/reply
  expression `{{http.request.host}} == {{http.request.tls.server_name}}`
 }}
 reverse_proxy @ctl unix/{sock} {{
  header_up {PEER} {{http.request.remote.host}}
  header_up -Cookie
  header_up -Proxy-Authorization
 }}
}}
https://*.{ZONE}:{PORT} {{
 bind 127.0.0.1
 tls {{
  on_demand
  issuer internal
 }}
 @guest expression `{{http.request.host}} == {{http.request.tls.server_name}}`
 reverse_proxy @guest unix/{sock}
}}
''')
cg=Path("/sys/fs/cgroup")/(next(l.split("::",1)[1] for l in Path("/proc/self/cgroup").read_text().splitlines() if l.startswith("0::")).lstrip("/"))
stop_sample=threading.Event();peak=[0,0,0]
def sample():
 while not stop_sample.is_set():
  try:
   peak[0]=max(peak[0],int((cg/"memory.current").read_text()))
   peak[1]=max(peak[1],int((cg/"pids.current").read_text()))
   peak[2]+=1
  except OSError:pass
  stop_sample.wait(.025)
threading.Thread(target=sample,daemon=True).start()
with contextlib.ExitStack() as scope:
 def run(args,label):
  out=scope.enter_context((d/(label+".log")).open("wb"))
  proc=subprocess.Popen(args,stdout=out,stderr=out,env=dict(os.environ,HOME=str(d),XDG_DATA_HOME=str(d),XDG_CONFIG_HOME=str(d/"conf")))
  def close():
   if proc.poll() is None:
    proc.terminate()
    try:proc.wait(3)
    except subprocess.TimeoutExpired:proc.kill();proc.wait(3)
  scope.callback(close)
  return proc
 py=sys.executable
 run([py,"-B",str(ROOT/"quick/relay.py"),"--port","28582","--ask-port","28583","--ask-zone",ZONE,
      "--ask-db",str(db),"--staging-https","--ingress-secret-file",str(sec),"--require-client-ip",
      "--ip-key-file",str(key),"--max-active","15","--cert-limit","20","--cert-window-days","7"],"broker")
 run([py,"-B",str(ROOT/"demo/deploy/quick-uds-ingress.py"),"--socket",str(sock),"--port","28582",
      "--secret-file",str(sec),"--require-client-ip"],"bridge")
 run(["/usr/bin/caddy","run","--adapter","caddyfile","--config",str(config)],"caddy")
 ca=d/"caddy/pki/authorities/local/root.crt"
 class LoopbackTLS(http.client.HTTPSConnection):
  def connect(self):
   raw=socket.create_connection(("127.0.0.1",PORT),timeout=self.timeout)
   try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
   except BaseException:raw.close();raise
 ctx=None
 def req(host,path,method="GET",body=None,headers=None):
  if ctx is None:ctx_now=ssl.create_default_context(cafile=str(ca))
  else:ctx_now=ctx
  c=LoopbackTLS(host,PORT,timeout=7,context=ctx_now)
  try:
   h={"Host":host+":10443"}
   if headers:h.update(headers)
   if isinstance(body,dict):
    body=json.dumps(body,separators=(",",":")).encode()
    h["Content-Type"]="application/json"
   c.request(method,path,body=body,headers=h)
   r=c.getresponse(); raw=r.read();return r.status,raw
  finally:c.close()
 def ctl(path,body=None,h=None):return req(HOST,path,"POST",body,h)
 started=time.monotonic()
 while True:
  try:
   if ctl("/v1/poll")== (401,b""):break
  except (OSError,http.client.HTTPException):pass
  if time.monotonic()-started>10:
   log=(d/"caddy.log").read_text(errors="replace")[-2000:]
   raise RuntimeError("closed local Caddy staging not ready: "+log)
  time.sleep(.1)
 ctx=ssl.create_default_context(cafile=str(ca))
 my,separate=(secrets.token_urlsafe(32) for _ in range(2))
 def enroll(name,who):
  return ctl("/v1/enroll",{"name":name,"port":8000,"duration_seconds":None},
             {OWNER:who,PEER:"198.51.100.12","X-Forwarded-For":"203.0.113.80"})
 pools=[]
 for i in range(COUNT):
  st,raw=enroll(f"capacity{i}",my if i<3 else separate)
  assert st==201,(i,st)
  data=json.loads(raw)
  label=data["route"];token=data["token"]
  assert re.fullmatch(r"qt-capacity[0-9]+",label)
  auth={"Authorization":"Bearer "+token,"X-Quick-Route":label}
  assert ctl("/v1/poll",b"",auth)[0]==204
  assert req(label+"."+ZONE,ROUTE)[0]==200
  pools.append((label,auth))
 st,raw=enroll("capacity-extra",my);v=json.loads(raw)
 assert st==409 and len(v["choices"])==3 and v["offer"]
 st,raw=enroll("unowned-choices",secrets.token_urlsafe(32));v=json.loads(raw)
 assert st==409 and v["choices"]==[] and v["offer"] is None
 print("15 accepted and ready with isolated certs; 16th rejected, same-IP foreign sees zero.",flush=True)
 # All fifteen peers survive beyond a full idle window with only valid control polling.
 alive_since=time.monotonic()
 while time.monotonic()-alive_since<16:
  assert all(ctl("/v1/poll",b"",auth)[0]==204 for _,auth in pools)
  time.sleep(.75)
 for label,_ in pools:
  assert req(label+"."+ZONE,ROUTE)[0]==200
 marker=b"capacity proof payload\n"*(32768//23)
 def batch(pool,leases,turn,strict):
  tasks=[]
  for label,_ in leases:
   tasks.append(pool.submit(req,label+"."+ZONE,"/payload?turn="+str(turn)))
  until=time.monotonic()+4
  pending=list(leases)
  while pending and time.monotonic()<until:
   next_pending=[]
   for label,auth in pending:
    status,raw=ctl("/v1/poll",b"",auth)
    if status==204:
     next_pending.append((label,auth));continue
    if not strict and status in (429,502,503,504):
     next_pending.append((label,auth));continue
    assert status==200,status
    j=json.loads(raw);assert j["path"]=="/payload?turn="+str(turn)
    sent=base64.b64encode(label.encode()+b"\n"+marker).decode()
    st,_=ctl("/v1/reply",{"id":j["id"],"status":200,"type":"application/octet-stream","body":sent},auth)
    if strict:assert st==204,st
   pending=next_pending
  if strict:assert not pending,len(pending)
  results=[f.result(timeout=8) for f in tasks]
  for (label,_),(status,raw) in zip(leases,results):
   if status==200:assert raw==label.encode()+b"\n"+marker
   else:assert not strict and status in (429,502,503,504),status
  return {k:sum(x[0]==k for x in results) for k in sorted(set(x[0] for x in results))}
 with futures.ThreadPoolExecutor(max_workers=COUNT) as pool:
  for i in range(0,COUNT,5):
   assert batch(pool,pools[i:i+5],i,True)=={200:5}
  burst=batch(pool,pools,20,False)
  print("Deliberate all-at-once 15-request burst statuses "+str(burst),flush=True)
  assert all(ctl("/v1/poll",b"",auth)[0]==204 for _,auth in pools)
  assert batch(pool,pools[0:5],21,True)=={200:5}
 print("All 15 held beyond idle, 5 at once per group exact unique payload, backpressure recovery verified.",flush=True)
 for label,auth in pools:
  assert ctl("/v1/poll",b'{"action":"close"}',auth)[0]==204
  assert req(label+"."+ZONE,ROUTE)[0]==404
 with sqlite3.connect(db) as con:
  total=con.execute("SELECT count(*) FROM names WHERE approved IS NOT NULL").fetchone()[0]
 assert total==COUNT,total
 stop_sample.set()
 kpeak=(cg/"memory.peak").read_text().strip()
 print(f"CAPACITY_OK active=15, overlapping exact route groups=4, owned choices only=3, closed=15, private cert approvals={total}")
 print(f"COMBINED cgroup memory sampled peak={peak[0]} bytes, kernel peak={kpeak}, tasks sampled peak={peak[1]}, samples={peak[2]}")
