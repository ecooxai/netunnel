// Dedicated, loopback-only Deno origin. No third-party imports or dynamic paths.
const args = new Map<string,string>();
for (let i=0;i<Deno.args.length;i+=2) {
  if (!["--port","--public-origin","--config","--readiness-id"].includes(Deno.args[i]) || !Deno.args[i+1] || args.has(Deno.args[i])) throw Error("invalid arguments");
  args.set(Deno.args[i],Deno.args[i+1]);
}
const port = Number(args.get("--port") || 19710);
if (!Number.isInteger(port)||port<1024||port>65535||port===10000) throw Error("expected unprivileged fixture port");
const external = new URL(args.get("--public-origin") || "https://dashboard.example.com");
if (external.protocol!=="https:" || external.href!==external.origin+"/") throw Error("expected exact HTTPS origin");
const readiness = args.get("--readiness-id");
if (readiness && !/^[a-f0-9]{32}$/.test(readiness)) throw Error("invalid readiness id");
type Config = {webtransportUrl:string|null,rtcAvailable:boolean,rtcOfferUrl:string|null,h2PingUrl:string|null,h3PingUrl:string|null};
const def:Config = {webtransportUrl:null,rtcAvailable:false,rtcOfferUrl:null,h2PingUrl:null,h3PingUrl:null};
async function config():Promise<Config> {
  const path=args.get("--config");
  if(!path)return {...def};
  try {
    const d=JSON.parse(await Deno.readTextFile(path));
    const result={...def};
    for(const k of ["webtransportUrl","rtcOfferUrl","h2PingUrl","h3PingUrl"] as const){
      if (d[k]==null) continue;
      const u=new URL(d[k],external.origin);
      if(u.protocol!=="https:"||u.hostname!==external.hostname||u.username||u.password||u.hash) throw Error("unsafe endpoint");
      result[k]=u.href;
    }
    result.rtcAvailable=d.rtcAvailable===true; return result;
  } catch {return {...def};}
}
const files:Record<string,[string,string]>=Object.assign(Object.create(null),{
  "/":["index.html","text/html; charset=utf-8"],"/index.html":["index.html","text/html; charset=utf-8"],
  "/app.js":["app.js","text/javascript; charset=utf-8"],"/style.css":["style.css","text/css; charset=utf-8"]
});
const oneMiB=1024*1024;
const payload = new Uint8Array(oneMiB);
let state=0x4e455455;
for(let i=0;i<payload.length;i++){state^=state<<13;state^=state>>>17;state^=state<<5;payload[i]=state>>>24;}
const hash=async (b:Uint8Array<ArrayBuffer>)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",b)),n=>n.toString(16).padStart(2,"0")).join("");
const checksum=await hash(payload);
const baseHeaders:Record<string,string>={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Timing-Allow-Origin":external.origin,"Access-Control-Allow-Origin":external.origin,"Access-Control-Expose-Headers":"Content-Length, X-Content-SHA256","Vary":"Origin"};
const response=(body:BodyInit|null,status=200,extra:Record<string,string>={})=>new Response(body,{status,headers:{...baseHeaders,...extra}});
const json=(obj:unknown)=>response(JSON.stringify(obj),200,{"Content-Type":"application/json; charset=utf-8"});
type Budget={n:number;at:number}; const buckets=new Map<string,Budget>();
function allowed(key:string,burst:number,perSec:number){
  const now=performance.now();let b=buckets.get(key);
  if(!b){if(buckets.size>=256)return false;b={n:burst,at:now};buckets.set(key,b);}
  b.n=Math.min(burst,b.n+(now-b.at)*perSec/1000);b.at=now;if(b.n<1)return false;b.n--;return true;
}
setInterval(()=>{const now=performance.now();for(const [k,v] of buckets) if(now-v.at>60000)buckets.delete(k);},60000);
async function take(req:Request,max:number):Promise<Uint8Array<ArrayBuffer>|number>{
  const length=req.headers.get("Content-Length");
  if (length!==null&&(!/^\d+$/.test(length)||Number(length)>max)) return 413;
  if(!req.body) return new Uint8Array(0);
  const reader=req.body.getReader();let total=0;const chunks:Uint8Array[]=[];
  let timeout=false;const timer=setTimeout(()=>{timeout=true;reader.cancel().catch(()=>{});},8000);
  try{
    for(;;){const v=await reader.read();if(timeout)return 408;if(v.done)break;total+=v.value.length;if(total>max){void reader.cancel().catch(()=>{});return 413;}chunks.push(v.value);}
    const out=new Uint8Array(total);let offset=0;for(const c of chunks){out.set(c,offset);offset+=c.length;}return out;
  }catch{return 400;}finally{clearTimeout(timer);reader.releaseLock();}
}
let wsActive=0, bodyActive=0;
Deno.serve({hostname:"127.0.0.1",port,onListen:({port})=>console.log("Deno demo origin on 127.0.0.1:"+port+"; download-sha256="+checksum)},async(req,info)=>{
  const remote=info.remoteAddr.hostname; // Never trust forwarded addresses for budgets; one tunnel shares the conservative quota.
  const origin=req.headers.get("origin");
  if(origin!==null && origin!==external.origin)return response("Origin not allowed",403);
  const url=req.url;const slash=url.indexOf("/",url.indexOf("://")+3),target=slash<0?"/":url.slice(slash);const cut=target.indexOf("?");const path=cut<0?target:target.slice(0,cut);
  if(target.length>12288)return response("Request URI too long",414);
  const method=req.method, get=method==="GET",head=method==="HEAD";
  if(!allowed(remote+":all",160,80))return response("Busy",429,{"Retry-After":"1"});
  if(path==="/health"&&get)return json({ok:true,service:"netunnel-deno-demo"});
  if(path==="/api/ping"&&get && readiness && target==="/api/ping?netunnel_ready="+readiness)
    return json({ok:true,target,managed_ready:readiness});
  if(path==="/api/ping"&&get)return json({ok:true,target});
  if(path==="/api/advanced"&&get)return json(await config());
  if(path==="/api/download" && (get||head)){
    if(get&&!allowed(remote+":transfer",8,0.8)) return response("Slow down",429,{"Retry-After":"2"});
    return response(head?null:payload,200,{"Content-Type":"application/octet-stream","Content-Disposition":'attachment; filename="netunnel-1MiB.bin"',"Content-Length":String(payload.length),"X-Content-SHA256":checksum});
  }
  const echo=path==="/api/echo"||path.startsWith("/api/echo/");
  if((echo && (get||method==="POST")) || (path==="/api/upload"&&method==="POST")){
    if(!allowed(remote+(echo?":echo":":transfer"),echo?48:8,echo?12:0.8))return response("Slow down",429,{"Retry-After":"2"});
    if(bodyActive>=8)return response("Try again",503);bodyActive++;
    try{
      const b=get?new Uint8Array(0):await take(req,echo?65536:oneMiB);
      if(typeof b==="number")return response("Body rejected",b);
      return json({target,method,type:req.headers.get("content-type")||"",bytes:b.length,sha256:await hash(b)});
    }finally{bodyActive--;}
  }
  if(path==="/ws" && get){
    if(req.headers.get("upgrade")?.toLowerCase()!=="websocket")return response("WebSocket required",426);
    if(origin!==external.origin)return response("Origin required",403);
    if(wsActive>=32||!allowed(remote+":ws",24,2))return response("Busy",429);
    const {socket,response:up}=Deno.upgradeWebSocket(req,{idleTimeout:30}); wsActive++;let closed=false;let n=12,last=performance.now(), lastMessage=last;
    const idle=setInterval(()=>{if(performance.now()-lastMessage>60000)socket.close(1001,"idle");},15000);
    const cleanup=()=>{if(!closed){closed=true;wsActive--;clearInterval(idle);}};
    socket.addEventListener("close",cleanup);socket.addEventListener("error",cleanup);
    socket.addEventListener("message",e=>{const now=performance.now(); n=Math.min(12,n+(now-last)*0.006);last=now;lastMessage=now;
      if(typeof e.data!=="string"||e.data.length>256||new TextEncoder().encode(e.data).length>256||n<1||socket.bufferedAmount>4096){socket.close(1008,"probe limit");return;}n--;socket.send(e.data);
    });return up;
  }
  if((get||head)&&Object.hasOwn(files,path)){
    const [name,type]=files[path];
    try{
      const data=await Deno.readFile(new URL("../public/"+name,import.meta.url));
      const conf=await config();const connect=new Set(["'self'",external.origin.replace(/^https:/,"wss:")]);
      for(const k of ["webtransportUrl","rtcOfferUrl","h2PingUrl","h3PingUrl"] as const){if(conf[k])connect.add(new URL(conf[k] as string).origin);}
      const policy="default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src "+[...connect].join(" ")+"; img-src 'self' data: blob:; media-src 'self' blob: data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
      return response(head?null:data,200,{"Content-Type":type,"Content-Length":String(data.length),"Content-Security-Policy":policy});
    }catch{return response("Asset unavailable",503);}
  }
  return response("Not found",404);
});

