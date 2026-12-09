'use strict';
const $=s=>document.querySelector(s), enc=new TextEncoder(), dec=new TextDecoder(), TICK=500;
document.documentElement.dataset.dashboardBuild='dashboard-alt-hops-integrity';
const PUBLIC_HOST='alternate.dashboard.example.com', PUBLIC_PORT='20443', ADVANCED_PORT='20543', localDev=['localhost','127.0.0.1','[::1]'].includes(location.hostname);
if((location.hostname!==PUBLIC_HOST||location.protocol!=='https:'||location.port!==PUBLIC_PORT)&&!localDev){
 document.body.textContent='This dashboard runs only at https://'+PUBLIC_HOST+':'+PUBLIC_PORT+'/';
 throw Error('Dashboard authority not authorized');
}
const states={}, hopKeys=['edge','origin'], labels={edge:['Browser ↔ relay','HTTPS round trip · measured here'],origin:['Relay ↔ Ruby','Tunnel round trip · measured at relay'],h2:['HTTP/2','HTTPS request · Ruby'],h3:['HTTP/3','QUIC to relay · Ruby round trip'],ws:['WebSocket','Message echo · Ruby'],rtc:['WebRTC','Data channel to relay · Ruby round trip'],wt:['WebTransport','Datagram to relay · Ruby round trip']};
function elem(tag,cls,txt){let n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n}
for(const [key,[name,sub]] of Object.entries(labels)){
 const card=elem('article','card'), intro=elem('div'),info=elem('div'),valbox=elem('div');
 card.id='card-'+key;card.dataset.samples='0';
 intro.append(elem('div','title',name),elem('div','desc',sub));
 const status=elem('div','status','Waiting'),val=elem('div','value','—'),stat=elem('div','stat','No samples');
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg'),line=document.createElementNS(svg.namespaceURI,'polyline');
 svg.setAttribute('class','plot');svg.setAttribute('aria-hidden','true');svg.setAttribute('viewBox','0 0 100 30');svg.setAttribute('preserveAspectRatio','none');line.setAttribute('stroke','currentColor');line.setAttribute('fill','none');line.setAttribute('vector-effect','non-scaling-stroke');svg.append(line);
 info.append(status);valbox.append(val,stat);card.append(intro,info,valbox,svg);$(hopKeys.includes(key)?'#hops':'#cards').append(card);
 states[key]={card,status,val,stat,line,values:[],n:0,window:[]};
}
function label(k,txt,kind=''){const s=states[k];s.status.textContent=txt;s.card.className='card '+kind;if(kind!=='live'){s.val.textContent='—';delete s.card.dataset.latestMs}}
function measure(k,ms,txt){if(!Number.isFinite(ms)||ms<0)return;const s=states[k];s.values.push(ms);if(s.values.length>32)s.values.shift();s.n++;s.card.dataset.samples=s.n;s.card.dataset.latestMs=ms;label(k,txt,'live');s.val.replaceChildren(document.createTextNode(ms.toFixed(ms<100?1:0)+' '),elem('small','','ms'));const a=[...s.values].sort((a,b)=>a-b),m=a.length>>1,med=a.length%2?a[m]:(a[m-1]+a[m])/2;
 if(hopKeys.includes(k)){s.window.push({at:performance.now(),ms});hopStats(k)}else s.stat.textContent='p50 '+med.toFixed(0)+' · n='+s.n;const hi=Math.max(10,...a)*1.08;s.line.setAttribute('points',s.values.map((n,i)=>(i*100/31).toFixed(1)+','+(28-25*n/hi).toFixed(1)).join(' '));}
function summarizeHop(values){const n=values.length;if(n===0)return {n,mean:null,spikePct:null};const sum=values.reduce((a,b)=>a+b,0),mean=sum/n;
 // Compare (sample - mean) to 30% of mean without display rounding or an arbitrary cutoff.
 const spikes=values.filter(ms=>ms>1.3*mean).length;return {n,mean,spikePct:100*spikes/n}}
function hopStats(k){const s=states[k],now=performance.now();s.window=s.window.filter(v=>v.at>now-60000).slice(-120);const {n,mean,spikePct}=summarizeHop(s.window.map(v=>v.ms));
 s.card.dataset.windowSamples=n;
 if(mean===null){delete s.card.dataset.averageMs;delete s.card.dataset.spikePercent;s.stat.textContent='No samples in last 60s';return}
 s.card.dataset.averageMs=mean;s.card.dataset.spikePercent=spikePct;s.stat.textContent='Mean '+mean.toFixed(1)+' ms · spikes '+spikePct.toFixed(1)+'% · '+n+' samples'}
let enabled=true,epoch=0,timer=null,config={},seq=0,sessions={},httpPending=new Set(),httpAbort=new Set(),configState='loading';
const token=()=> (++seq).toString(36)+'.'+Math.round(performance.now()*100).toString(36);
const good=(g)=>g===epoch&&enabled&&!document.hidden;
const URLonHost=raw=>{if(typeof raw!=='string'||!raw||raw.length>2048)return null;try{const u=new URL(raw,location.href);return u.hostname===location.hostname&&(localDev?u.origin===location.origin:u.protocol==='https:'&&[PUBLIC_PORT,ADVANCED_PORT].includes(u.port))&&!u.username&&!u.password&&!u.hash?u:null}catch{return null}};
async function readCfg(){
 for(let i=0;i<2;i++){let retry=false;
  try{
   const r=await fetch('/api/advanced',{cache:'no-store',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(12000)});
   if(!r.ok){retry=[429,502,503,504].includes(r.status);void r.body?.cancel().catch(()=>{})}
   else{
    const raw=await r.json();
    if(!raw||typeof raw!=='object'||Array.isArray(raw)||typeof raw.rtcAvailable!=='boolean')break;
    const next={};
    for(const k of ['h2PingUrl','h3PingUrl','webtransportUrl','rtcOfferUrl'])next[k]=URLonHost(raw[k])?.href||null;
    next.rtcAvailable=raw.rtcAvailable&&(raw.rtcOfferUrl==null||next.rtcOfferUrl!==null);
    config=next;configState='ready';return
   }
  }catch(e){retry=e.name==='TimeoutError'||e.name==='AbortError'||e instanceof TypeError}
  if(!retry||i===1)break;await wait(500);
 }
 configState='unavailable'
}
function tickHTTP(raw,want,g){let u=URLonHost(raw);if(!u)return;const base=u.href;if(httpPending.has(base))return;
 httpPending.add(base);const ctl=new AbortController();httpAbort.add(ctl);const timeout=setTimeout(()=>ctl.abort(),4000);
 u.searchParams.set('probe',token());const t=performance.now();(async()=>{try{
 const r=await fetch(u,{cache:'no-store',redirect:'error',credentials:'omit',signal:ctl.signal});if(!r.ok)throw Error('HTTP '+r.status);
 const body=await r.json();if(!body.ok)throw Error('Unexpected ping reply');const ms=performance.now()-t;
 let entry=performance.getEntriesByName(u.href,'resource').at(-1);
 if(!entry){await new Promise(done=>setTimeout(done,0));entry=performance.getEntriesByName(u.href,'resource').at(-1)}
 if(!good(g))return;const proto=String(entry?.nextHopProtocol||'').toLowerCase(),actual=/^h3(?:-|$)/.test(proto)?'h3':proto==='h2'?'h2':'';
 if(actual===want)measure(want,ms,proto.toUpperCase()+' confirmed');else if(actual&&base===new URL(config.h2PingUrl||'/api/ping',location.href).href&&!config.h3PingUrl&&configState==='ready'){measure(actual,ms,proto.toUpperCase()+' confirmed');label(want===actual?(actual==='h2'?'h3':'h2'):want,'Not negotiated','warn')}
 else label(want,proto?'Fallback: '+proto:'Protocol not reported','warn');
 if(configState==='ready'&&!config.h3PingUrl&&want==='h2'&&actual!=='h3')label('h3','Not negotiated on this origin','warn');
 }catch(e){if(good(g))label(want,e.name==='AbortError'?'Probe timed out':'No response / '+String(e.message).slice(0,45),'warn')}
 finally{clearTimeout(timeout);httpAbort.delete(ctl);if(g===epoch)httpPending.delete(base)}})()}
function remove(k){const s=sessions[k];if(!s)return;delete sessions[k];clearTimeout(s.limit);s.abort.abort();try{s.close?.()}catch{}}
function stopped(k,s,why){if(sessions[k]!==s)return;remove(k);label(k,why,'warn')}
function receive(k,s,text){if(sessions[k]!==s||!s.pending||text!==s.pending.msg)return;let rtt=performance.now()-s.pending.t;s.pending=null;measure(k,rtt,'Echo verified')}
function spawn(k,g){remove(k);const s={g,pending:null,send:null,close:null,abort:new AbortController(),limit:null};sessions[k]=s;label(k,'Connecting…');
 s.limit=setTimeout(()=>stopped(k,s,'Connection timed out'),12000);
 const ready=(send)=>{if(sessions[k]!==s||!good(g))return;clearTimeout(s.limit);s.send=send;label(k,'Connected · waiting for echo')};
 (async()=>{if(k==='ws'){const u=new URL('/ws',location.href);u.protocol=u.protocol==='https:'?'wss:':'ws:';const ws=new WebSocket(u);s.close=()=>ws.close();ws.onopen=()=>ready(v=>ws.send(v));ws.onmessage=e=>receive(k,s,e.data);ws.onerror=()=>stopped(k,s,'WebSocket unavailable');ws.onclose=()=>stopped(k,s,'Socket closed');return}
 if(k==='rtc'){if(!config.rtcAvailable){stopped(k,s,'Not enabled at edge');return}if(!window.RTCPeerConnection){stopped(k,s,'Browser unsupported');return}
 const pc=new RTCPeerConnection({iceServers:[]}),ch=pc.createDataChannel('netunnel-latency');s.close=()=>{ch.close();pc.close()};ch.onopen=()=>ready(v=>ch.send(v));ch.onmessage=e=>receive(k,s,e.data);ch.onclose=()=>stopped(k,s,'Data channel closed');pc.onconnectionstatechange=()=>{if(['failed','closed'].includes(pc.connectionState))stopped(k,s,'Peer connection failed')};
 await pc.setLocalDescription(await pc.createOffer());if(pc.iceGatheringState!=='complete')await new Promise((resolve,reject)=>{const done=()=>{if(pc.iceGatheringState==='complete')resolve()};pc.addEventListener('icegatheringstatechange',done);s.abort.signal.addEventListener('abort',()=>reject(Error('Cancelled')),{once:true});done()});
 if(sessions[k]!==s)return;const offerUrl=URLonHost(config.rtcOfferUrl||'/rtc/offer');if(!offerUrl)throw Error('Unconfigured signaling URL');const res=await fetch(offerUrl,{method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':'application/json'},body:JSON.stringify({type:pc.localDescription.type,sdp:pc.localDescription.sdp}),signal:s.abort.signal});if(!res.ok)throw Error('Signaling '+res.status);await pc.setRemoteDescription(await res.json());return}
 const url=URLonHost(config.webtransportUrl);if(!url){stopped(k,s,'Not enabled at edge');return}if(!window.WebTransport){stopped(k,s,'Browser unsupported');return}
 const wt=new WebTransport(url.href);s.close=()=>wt.close();wt.closed.then(()=>stopped(k,s,'Session closed'),()=>stopped(k,s,'Session failed'));await wt.ready;if(sessions[k]!==s)return;
 const w=wt.datagrams.writable.getWriter(),r=wt.datagrams.readable.getReader();ready(v=>w.write(enc.encode(v)));while(sessions[k]===s){const v=await r.read();if(v.done)break;receive(k,s,dec.decode(v.value))}
 })().catch(e=>stopped(k,s,String(e.message||'Connection failed').slice(0,70)))}
function tickHop(k,g){hopStats(k);const base=k==='edge'?'/api/edge-ping':'/api/hops';if(httpPending.has(base))return;httpPending.add(base);
 const ctl=new AbortController();httpAbort.add(ctl);const limit=setTimeout(()=>ctl.abort(),4000),started=performance.now();
 const nonce=token();(async()=>{try{const res=await fetch(base+'?probe='+nonce,{cache:'no-store',redirect:'error',credentials:'omit',signal:ctl.signal});if(!res.ok)throw Error('HTTP '+res.status);const j=await res.json(),elapsed=performance.now()-started;if(!good(g))return;
 if(j.ok!==true||j.probe!==nonce||k==='origin'&&(!Number.isFinite(j.originRttMs)||j.originRttMs<0))throw Error('No sample');measure(k,k==='edge'?elapsed:j.originRttMs,k==='edge'?'Relay response verified':'Ruby response verified');
 }catch(e){if(good(g))label(k,e.name==='AbortError'?'Probe timed out':'No live sample','warn')}
 finally{clearTimeout(limit);httpAbort.delete(ctl);if(g===epoch)httpPending.delete(base)}})()}
function tick(g){if(!good(g))return;for(const k of hopKeys)tickHop(k,g);tickHTTP(config.h2PingUrl||'/api/ping','h2',g);if(config.h3PingUrl&&new URL(config.h3PingUrl,location.href).href!==new URL(config.h2PingUrl||'/api/ping',location.href).href)tickHTTP(config.h3PingUrl,'h3',g);
 for(const k of ['ws','rtc','wt']){const s=sessions[k];if(!s?.send)continue;if(s.pending){if(performance.now()-s.pending.t>3000){s.pending=null;label(k,'Echo timed out','warn')}else continue}const msg=token();s.pending={t:performance.now(),msg};try{Promise.resolve(s.send(msg)).catch(()=>stopped(k,s,'Send failed'))}catch{stopped(k,s,'Send failed')}}}
function applyAdvanced(g){
 if(!good(g))return;
 if(configState!=='ready'){const txt=configState==='loading'?'Loading test configuration…':'Test configuration unavailable';for(const k of ['h3','rtc','wt'])label(k,txt,configState==='loading'?'':'warn');return}
 label('h3',config.h3PingUrl?'Waiting for QUIC probe':'Awaiting negotiated protocol');
 for(const k of ['rtc','wt'])if(!sessions[k])spawn(k,g)
}
function sync(){++epoch;clearInterval(timer);for(const x of httpAbort)x.abort();httpAbort.clear();httpPending.clear();for(const k of ['ws','rtc','wt'])remove(k);const g=epoch;
 if(!enabled||document.hidden){for(const k in states)label(k,'Paused');return}
 for(const k in states)label(k,'Waiting for probe');spawn('ws',g);applyAdvanced(g);tick(g);timer=setInterval(()=>tick(g),TICK)}
$('#toggle').onclick=()=>{enabled=!enabled;$('#toggle').textContent=enabled?'Pause tests':'Resume tests';sync()};document.addEventListener('visibilitychange',sync);window.addEventListener('pagehide',()=>{enabled=false;sync()});
$('#host').textContent=location.host.toUpperCase();$('#jump').onclick=()=>{const b=$('#jump');b.classList.remove('hopping');void b.offsetHeight;b.classList.add('hopping')};
if(performance.setResourceTimingBufferSize)performance.setResourceTimingBufferSize(2000);
performance.addEventListener('resourcetimingbufferfull',()=>performance.clearResourceTimings());
const checklist=[['path','URL paths'],['query','Query parameters'],['post','JSON + text POST'],['image','PNG image POST'],['audio','WAV audio POST']];
for(const [k,title] of checklist){const li=elem('li','',title);li.id='check-'+k;li.append(elem('span','','Waiting'));$('#checks').append(li)}
function result(k,state,txt){const el=$('#check-'+k);el.dataset.result=state;el.querySelector('span').textContent=txt}
const sha=async a=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',a))).map(x=>x.toString(16).padStart(2,'0')).join('');
async function tinyPng(){const c=document.createElement('canvas');c.width=c.height=4;const x=c.getContext('2d');x.fillStyle='#c9f276';x.fillRect(0,0,4,4);x.fillStyle='#213428';x.fillRect(1,1,2,2);const b=await new Promise((res,rej)=>c.toBlob(v=>v?res(v):rej(Error('Canvas export unavailable')),'image/png'));return b.arrayBuffer()}
function tinyWav(){const frames=64,ar=new ArrayBuffer(44+frames*2),v=new DataView(ar);function word(s,o){for(let i=0;i<s.length;i++)v.setUint8(o+i,s.charCodeAt(i))}const n16=(i,n)=>v.setUint16(i,n,true),n32=(i,n)=>v.setUint32(i,n,true);word('RIFF',0);n32(4,36+2*frames);word('WAVEfmt ',8);n32(16,16);n16(20,1);n16(22,1);n32(24,8000);n32(28,16000);n16(32,2);n16(34,16);word('data',36);n32(40,frames*2);for(let i=0;i<frames;i++)v.setInt16(44+2*i,Math.round(Math.sin(2*Math.PI*i/16)*1800),true);return ar}
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function getTarget(path){
 for(let attempt=0;attempt<2;attempt++){
  let response,data;
  try{response=await fetch(path,{cache:'no-store',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(8000)})}
  catch(err){if(attempt===0&&(err.name==='TimeoutError'||err.name==='AbortError'||err instanceof TypeError)){await wait(400);continue}throw err}
  if(attempt===0&&[429,502,503,504].includes(response.status)){await response.body?.cancel().catch(()=>{});await wait(500);continue}
  if(!response.ok)throw Error('HTTP '+response.status);
  try{data=await response.json()}
  catch(err){if(attempt===0&&(err.name==='TimeoutError'||err.name==='AbortError'||err instanceof TypeError)){await wait(400);continue}throw err}
  return data.target;
 }
}
async function targetCheck(paths){for(const path of paths){if(await getTarget(path)!==path)throw Error('Request-target changed at '+path.split('?')[0])}return paths.length+'/'+paths.length+' exact targets'}
async function postCheck(path,type,buffer){const r=await fetch(path,{method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':type},body:buffer,cache:'no-store',signal:AbortSignal.timeout(10000)});if(!r.ok)throw Error('HTTP '+r.status);const j=await r.json();if(j.method!=='POST'||j.target!==path||j.type!==type||j.bytes!==buffer.byteLength||j.sha256!==await sha(buffer))throw Error('Echo metadata or SHA-256 mismatch');return buffer.byteLength+' bytes · SHA-256 matched'}
async function checks(){const btn=$('#recheck');btn.disabled=true;for(const [k] of checklist)result(k,'running','Testing…');
 const cases={path:()=>targetCheck(['/api/echo/a%2Fb','/api/echo/two//levels','/api/echo/%E2%98%83','/api/echo/one/two/three/']),query:()=>targetCheck(['/api/ping?colour=red&colour=blue&empty=&flag','/api/ping?a=x%2By&b=x+y&c=x%20y','/api/ping?z=last&literal=a;b&esc=%3B&unicode=%E2%98%83']),post:async()=>{await postCheck('/api/echo?kind=text','text/plain',enc.encode('Pulse Arcade / hello + &=; ☃').buffer);await postCheck('/api/echo?kind=json','application/json',enc.encode(JSON.stringify({tag:'Pulse',sample:{rtt:12,marks:'☃?&=+%;'}})).buffer);return '2/2 types · SHA-256 matched'},image:async()=>postCheck('/api/echo?kind=image','image/png',await tinyPng()),audio:()=>postCheck('/api/echo?kind=audio','audio/wav',tinyWav())};
 await Promise.all(checklist.map(async([k])=>{try{result(k,'pass','PASS · '+await cases[k]())}catch(e){result(k,'fail','FAIL · '+String(e.message).slice(0,70))}}));btn.disabled=false}
$('#recheck').onclick=checks;
const rate=(n,t)=>((8*n)/(t*1000)).toFixed(2)+' Mbps · '+(n/1048576).toFixed(2)+' MiB / '+(t/1000).toFixed(2)+' s';
let saveUrl='';
async function transfer(dir){const down=dir==='download',btn=$('#'+dir),out=$(down?'#speed':'#upspeed'),peer=$(down?'#upload':'#download'),save=$('#save');btn.disabled=peer.disabled=true;out.textContent=down?'Downloading…':'Uploading…';
 try{if(down){save.hidden=true;if(saveUrl){URL.revokeObjectURL(saveUrl);saveUrl=''}const t=performance.now(),r=await fetch('/api/download?run='+token(),{cache:'no-store',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(30000)});if(!r.ok)throw Error('HTTP '+r.status);const b=await r.arrayBuffer(),elapsed=performance.now()-t;if(b.byteLength!==1048576)throw Error('Unexpected download size');const expected=r.headers.get('X-Content-SHA256');if(expected&&await sha(b)!==expected)throw Error('SHA-256 mismatch');out.textContent='Download: '+rate(b.byteLength,elapsed)+(expected?' · verified':'');saveUrl=URL.createObjectURL(new Blob([b],{type:'application/octet-stream'}));save.href=saveUrl;save.hidden=false}
 else{const data=new Uint8Array(1048576);for(let i=0;i<data.length;i+=65536)crypto.getRandomValues(data.subarray(i,i+65536));const expect=await sha(data.buffer),t=performance.now(),r=await fetch('/api/upload',{method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':'application/octet-stream'},body:data,signal:AbortSignal.timeout(30000)});if(!r.ok)throw Error('HTTP '+r.status);const j=await r.json(),elapsed=performance.now()-t;if(j.bytes!==data.length||j.sha256!==expect)throw Error('Upload byte count or SHA-256 mismatch');out.textContent='Upload: '+rate(j.bytes,elapsed)+' · verified'}}
 catch(e){out.textContent=(down?'Download':'Upload')+' failed: '+String(e.message).slice(0,100)}finally{btn.disabled=peer.disabled=false}}
$('#download').onclick=()=>transfer('download');$('#upload').onclick=()=>transfer('upload');sync();void readCfg().then(()=>applyAdvanced(epoch));checks();
