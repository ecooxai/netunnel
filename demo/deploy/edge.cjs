'use strict';
const fs=require('node:fs'),tls=require('node:tls'),http=require('node:http'),h2=require('node:http2');
const H=process.env.NETUNNEL_DEMO_HOST||'dashboard.example.com', A=process.env.NETUNNEL_DEMO_BIND||'127.0.0.1', O='https://'+H;
const dir=process.env.CREDENTIALS_DIRECTORY, ctx=tls.createSecureContext({cert:fs.readFileSync(dir+'/leaf.pem'),key:fs.readFileSync(dir+'/leaf.key'),minVersion:'TLSv1.2'});
const target=19713, advancedPort=19020, ws=new Set(), buckets=new Map(); const streams=new http.Agent({keepAlive:true,maxSockets:24,maxFreeSockets:4,timeout:12000});
function budget(ip,n){let now=Date.now(), item=buckets.get(ip)||{t:now,v:180};item.v=Math.min(180,item.v+(now-item.t)*0.025);item.t=now;if(!buckets.has(ip)&&buckets.size>=2048)return false;buckets.set(ip,item);if(item.v<n)return false;item.v-=n;return true}
setInterval(()=>{for(const [ip,b] of buckets)if(Date.now()-b.t>120000)buckets.delete(ip)},60000).unref();
const safe=new Set(['/','/index.html','/style.css','/app.js','/api/advanced','/api/edge-ping','/api/hops','/api/ping','/health','/api/download','/api/echo','/api/upload','/rtc/offer']);
function allowedPath(path){return path.length<=14000 && !/[\x00-\x20\x7f]/.test(path) && (safe.has(path.split('?')[0])||path.startsWith('/api/echo/'))}
function reply(r,s,m){if(!r.headersSent && !r.destroyed)r.writeHead(s,{'content-type':'text/plain; charset=utf-8','cache-control':'no-store'});if(!r.destroyed)r.end(m)}
function valid(req,port){let x=req.headers[':authority']||req.headers.host;return req.socket.servername?.toLowerCase()===H && typeof x==='string' && (x.toLowerCase()===H+':'+port||(port===443&&x.toLowerCase()===H)) && (!req.headers.host||req.headers.host.toLowerCase()===x.toLowerCase())}
let hopBusy=0, counter=0;
function json(r,status,obj){r.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});r.end(JSON.stringify(obj))}
function hop(r,probe){
 if(hopBusy>=12)return json(r,503,{ok:false,probe,originRttMs:null});hopBusy++;
 const path='/api/ping?netunnel_hop='+process.pid+'-'+(++counter), t=performance.now();
 let done=false;
 const finish=(ok)=>{if(done)return;done=true;hopBusy--;if(!r.destroyed)json(r,ok?200:503,{ok,probe,originRttMs:ok?Number((performance.now()-t).toFixed(2)):null})};
 const q=http.get({hostname:'127.0.0.1',port:target,path,headers:{host:H},agent:streams,timeout:2500},s=>{
  let body='';s.setEncoding('utf8');s.on('data',d=>{body+=d;if(body.length>1024){s.destroy();finish(false)}});s.on('error',()=>finish(false));s.on('end',()=>{try{let b=JSON.parse(body);finish(s.statusCode===200&&b.ok===true&&b.target===path)}catch{finish(false)}})
 });const deadline=setTimeout(()=>{q.destroy();finish(false)},2800);q.on('close',()=>clearTimeout(deadline));q.on('error',()=>finish(false));q.on('timeout',()=>q.destroy());
}
function server(port,alt){
 const s=h2.createSecureServer({allowHTTP1:true,settings:{maxConcurrentStreams:32,maxHeaderListSize:16384},maxSessionMemory:6,minVersion:'TLSv1.2',SNICallback:(n,cb)=>n.toLowerCase()===H?cb(null,ctx):cb(Error('SNI mismatch')),requestTimeout:12000,headersTimeout:8000,maxHeaderSize:16384});
 s.on('request',async(req,res)=>{
  if(!valid(req,port))return reply(res,421,'Unexpected hostname');
  let path=req.url||'', stem=path.split('?')[0],method=req.method, ip=req.socket.remoteAddress||'';
  if(!allowedPath(path))return reply(res,404,'Not found');
  if(alt && stem!=='/api/ping')return reply(res,404,'Only /api/ping is served here');
  if(!['GET','HEAD','POST','OPTIONS'].includes(method))return reply(res,405,'Unsupported method');
  if(req.headers.origin && req.headers.origin!==O)return reply(res,403,'Unexpected origin');
  if(!budget(ip,stem==='/api/download'||stem==='/api/upload'?30:1))return reply(res,429,'Please slow down');
  if(alt){res.setHeader('alt-svc','h3=":443"; ma=300');res.setHeader('access-control-allow-origin',O);res.setHeader('timing-allow-origin',O);res.setHeader('cache-control','no-store');if(method==='OPTIONS'){res.setHeader('access-control-allow-methods','GET, HEAD, OPTIONS');res.writeHead(204);return res.end()}res.setHeader('content-type','application/json');return res.end(JSON.stringify({ok:true,scope:'edge',transport:'tcp-bootstrap'}))}
  if(!alt && (stem==='/api/hops'||stem==='/api/edge-ping')){if(method!=='GET')return reply(res,405,'GET only');let probe=new URL(path,O).searchParams.get('probe')??'';if(!/^[a-zA-Z0-9._:-]{0,128}$/.test(probe))return reply(res,400,'Invalid probe');if(stem==='/api/hops')return hop(res,probe);return json(res,200,{ok:true,scope:'edge',probe})}
  let rtc=stem==='/rtc/offer';
  if(rtc && (!fs.existsSync('/opt/netunnel-dashboard/rtc.enabled') || method!=='POST' || req.headers.origin!==O))return reply(res,404,'RTC not provisioned');
  let limit=method==='POST'?(stem==='/api/upload'?1048576:65536):0;
  let length=req.headers['content-length'];if(length!==undefined && (!/^\d+$/.test(length)||Number(length)>limit))return reply(res,413,'Body too large');
  try{
   let bytes=0,data=[];for await(const p of req){bytes+=p.length;if(bytes>limit){return reply(res,413,'Body too large')} data.push(p)}
   let headers={'host':H,'content-length':bytes};for(let k of ['content-type','origin','accept'])if(req.headers[k])headers[k]=req.headers[k];if(rtc)headers['x-demo-peer']=ip;
   const u=http.request({host:'127.0.0.1',port:rtc?advancedPort:target,method,path,headers,agent:streams,timeout:15000},r=>{
    if(res.destroyed){r.destroy();return}
    let o={};for(let k of ['content-type','content-length','cache-control','content-disposition','content-security-policy','access-control-allow-origin','timing-allow-origin','vary','allow','x-content-type-options','referrer-policy','permissions-policy','etag','x-demo-sha256','x-content-sha256','access-control-expose-headers','x-frame-options','retry-after'])if(r.headers[k]!==undefined)o[k]=r.headers[k];o['x-content-type-options']='nosniff';
    res.writeHead(r.statusCode,o);r.on('error',()=>res.destroy());r.pipe(res);
   });u.on('timeout',()=>u.destroy());u.on('error',()=>res.headersSent?res.destroy():reply(res,502,'Demo origin disconnected'));res.on('close',()=>{if(!res.writableEnded)u.destroy()});u.end(data.length?Buffer.concat(data,bytes):undefined)
  }catch(e){reply(res,400,'Invalid request')}
 });
 s.on('upgrade',(req,sock,head)=>{
  if(alt||!valid(req,port)||req.url!=='/ws'||req.method!=='GET'||req.headers.origin!==O||!budget(sock.remoteAddress||'',5)||ws.size>=32||String(req.headers.upgrade).toLowerCase()!=='websocket'||req.headers['sec-websocket-version']!=='13'||!(/^[a-zA-Z0-9+/]{22}==$/.test(req.headers['sec-websocket-key']||'')))return sock.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
  const u=http.request({host:'127.0.0.1',port:target,path:'/ws',method:'GET',agent:false,headers:{host:H,origin:O,connection:'Upgrade',upgrade:'websocket','sec-websocket-version':'13','sec-websocket-key':req.headers['sec-websocket-key']},timeout:8000});
  let ended=false,destroy=()=>{if(ended)return;ended=true;ws.delete(sock);sock.destroy();u.destroy()};sock.on('error',destroy);sock.on('close',destroy);
  u.on('upgrade',(r,peer,rest)=>{const accept=r.headers['sec-websocket-accept'];if(!/^[a-zA-Z0-9+/]{27}=$/.test(accept||'')){peer.destroy();return destroy()}ws.add(sock);sock.setTimeout(30000,()=>sock.destroy());peer.setTimeout(30000,()=>peer.destroy());peer.on('error',destroy);peer.on('close',destroy);sock.once('close',()=>peer.destroy());sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');if(rest.length)sock.write(rest);if(head.length)peer.write(head);sock.pipe(peer).pipe(sock)});
  u.on('response',r=>{r.resume();destroy()});u.on('timeout',destroy);u.on('error',destroy);u.end()
 });
 s.on('connect',(_r,so)=>so.destroy());s.on('session',x=>x.setTimeout(35000,()=>x.close()));s.on('stream',x=>x.setTimeout(16000,()=>x.close()));s.maxConnections=100;s.listen(port,A);
}
server(443,false);if(process.env.ADVANCED_TCP==='yes')server(19443,true);

