#!/usr/bin/env python3
import argparse,contextlib,http.server,subprocess,sys,threading,tempfile,pathlib,os,secrets,time,shutil,ssl,socket,json
p=argparse.ArgumentParser();p.add_argument('--repo',type=pathlib.Path,default=pathlib.Path(__file__).resolve().parents[2]);p.add_argument('--skip-idle',action='store_true',help='skip 30-second idle timeout test only');p.add_argument('--caddy',required=True);p.add_argument('--chromium',required=True);a=p.parse_args()
here=pathlib.Path(__file__).resolve().parent;sys.path.insert(0,str(a.repo.resolve()/'quick'))
from relay import Relay
from client import Control,forward
from caddy_ask import Ask,Ledger
from smoke import serving
from staging import STAGE_PORT,STAGE_ZONE,READY_PATH
from https_staging_smoke import available,https
from qa_edge import run_edge
from admission import ordinary_checks
def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def apppage(targets):
 cfg=json.dumps(targets)
 return ('''<!doctype html><meta charset=utf-8><title>Quick WSS browser QA</title><h1>Quick WSS</h1><button id="chat">Text chat</button><output id="out_chat">Ready</output><button id="stream">Binary frame</button><output id="out_stream">Ready</output>
<script>const targets='''+cfg+''';for(const kind of Object.keys(targets)) document.getElementById(kind).onclick=()=>{
 const o=document.getElementById('out_'+kind),s=new WebSocket(targets[kind]);s.binaryType='arraybuffer';
 const text='Pong 🏓 · café', bin=Uint8Array.from({length:4096},(_,i)=>(i*13+11)%256);let state=0;
 o.textContent='Running';s.onerror=()=>o.textContent='FAIL '+kind+' handshake/transport';
 s.onmessage=e=>{if(state===0&&e.data==='ready:'+kind){state=1;s.send(kind==='chat'?text:bin);return;}
 const ok=kind==='chat'?e.data==='chat says: '+text:e.data instanceof ArrayBuffer&&e.data.byteLength===bin.length&&new Uint8Array(e.data).every((v,i)=>v===(bin[i]^90));
 if(state!==1||!ok){o.textContent='FAIL '+kind+' payload';s.close();return;}state=2;s.close(1000,'done');};
 s.onclose=e=>{o.textContent=state===2&&e.code===1000?'PASS '+kind+' greeting, '+(kind==='chat'?'UTF-8 echo':'4096 exact transformed bytes')+', close 1000':'FAIL '+kind+' close '+e.code+' state='+state;};
};</script>''').encode()
def run(*cmd,**kw):return subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,**kw)
def nss(root,ca,label):
 for sub in ['.pki/nssdb','.local/share/pki/nssdb']:
  db=root/sub;db.mkdir(exist_ok=True,parents=True)
  if not (db/'cert9.db').exists():run('certutil','-N','-d','sql:'+str(db),'--empty-password')
  run('certutil','-A','-n',label,'-d','sql:'+str(db),'-t','C,,','-i',str(ca))
def appcert(w):
 ca=w/'ui-ca.crt';key=w/'ui-ca.key';cert=w/'ui.crt';sk=w/'ui.key';csr=w/'ui.csr';ext=w/'ui.ext'
 ext.write_text('subjectAltName=DNS:qa-ui.example.test\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
 run('openssl','req','-new','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Offline QA','-keyout',str(key),'-out',str(ca),stderr=subprocess.DEVNULL)
 run('openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=qa-ui.example.test','-keyout',str(sk),'-out',str(csr),stderr=subprocess.DEVNULL)
 run('openssl','x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(key),'-CAcreateserial','-days','1','-extfile',str(ext),'-out',str(cert),stderr=subprocess.DEVNULL)
 return ca,cert,sk
def stop(proc):
 if proc.poll() is None:proc.terminate()
 try:proc.wait(2)
 except subprocess.TimeoutExpired:proc.kill();proc.wait()
if available(STAGE_PORT):raise SystemExit('10443 is busy; not touching it')
with tempfile.TemporaryDirectory(prefix='quick-wss-browser-') as td,contextlib.ExitStack() as stack:
 d=pathlib.Path(td);h=d/'home';h.mkdir();appca,cert,sk=appcert(d);nss(h,appca,'local app browser test')
 targets={};errors=[];ui=port();page='https://qa-ui.example.test:'+str(ui)
 class UI(http.server.BaseHTTPRequestHandler):
  def do_GET(self):
   data=apppage(targets);self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
  def log_message(self,*_):pass
 uihttp=http.server.ThreadingHTTPServer(('127.0.0.1',ui),UI);sslctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sslctx.load_cert_chain(cert,sk);uihttp.socket=sslctx.wrap_socket(uihttp.socket,server_side=True);stack.enter_context(serving(uihttp))
 secret=secrets.token_urlsafe(32);ledger=Ledger(d/'ledger.sqlite3')
 relay=stack.enter_context(serving(Relay(0,ledger=ledger,stage_secret=secret,ip_key=secrets.token_bytes(32),max_active=4)))
 ask=stack.enter_context(serving(Ask(0,relay,STAGE_ZONE)))
 ca=stack.enter_context(run_edge(a.repo.resolve(),a.caddy,d,ask.server_port,relay.server_port,secret))
 nss(h,ca,'local quick relay test')
 maps=['MAP qa-ui.example.test 127.0.0.1'];stops=[]
 for kind in ('chat','stream'):
  po=port();deno=shutil.which('deno');proc=subprocess.Popen([deno,'run','--no-prompt','--allow-net=127.0.0.1:'+str(po),str(here/'qa_origin.ts'),kind,str(po)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);stack.callback(stop,proc)
  for _ in range(60):
   if available(po):break
   time.sleep(.05)
  assert available(po)
  ctl=Control(stage=True,lab_ca=ca,lab_port=STAGE_PORT);ctl.ws_path='/'+kind;ctl.ws_origin=page;ctl.owner_token=secrets.token_urlsafe(32)
  route,token,ttl,url=ctl.enrollment(local_port=po,nickname='wss-'+kind,duration=None)
  guest=route+'.'+STAGE_ZONE;targets[kind]='wss://'+guest+':'+str(STAGE_PORT)+'/'+kind+'?mode=echo&v=two&v=one';maps.append('MAP '+guest+' 127.0.0.1')
  ev=threading.Event()
  def work(chan=ctl,origin=po,label=route,bearer=token,lease=ttl,st=ev):
   try:forward(chan,origin,label,bearer,lease,stop_event=st)
   except Exception as exc:errors.append(repr(exc))
   finally:chan.close()
  t=threading.Thread(target=work,daemon=True);t.start();stops.append((ev,t))
  def join(e=ev,th=t):e.set();th.join(4)
  stack.callback(join)
  for _ in range(35):
   if https(ca,guest,READY_PATH)[0]==200:break
   time.sleep(.08)
 print('Verified local CA, isolated hosts, two separate opt-in origins. Running Chromium.',flush=True)
 env={**os.environ,'HOME':str(h),'XDG_CONFIG_HOME':str(h/'.config'),'XDG_DATA_HOME':str(h/'.local/share')}
 subprocess.run(['node',str(here/'browser.cjs'),a.chromium,str(d),page,','.join(maps)],check=True,timeout=80,env=env)
 ordinary_checks(ca,targets['chat'],page,check_idle=not a.skip_idle)
 assert not errors,errors
print('PASS private fixtures stopped; no live public requests')
