// Actual Chromium origin, browser-generated handshake/frames, physical button click.
'use strict';
const fs=require('node:fs/promises'), path=require('node:path'), {spawn}=require('node:child_process');
async function main(){
  const [bin, work, page, mapping] = process.argv.slice(2);
  const profile=path.join(work,'chrome');
  const proc=spawn(bin,['--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check',
    '--disable-background-networking','--no-proxy-server','--remote-debugging-address=127.0.0.1',
    '--remote-debugging-port=0','--user-data-dir='+profile,'--host-resolver-rules='+mapping,'about:blank'],{stdio:['ignore','ignore','ignore']});
  const sleep=ms=>new Promise(ok=>setTimeout(ok,ms));
  async function wait(fn,desc){for(let i=0;i<270;i++){try{const out=await fn();if(out)return out;}catch{}await sleep(80);}throw Error(desc);}
  let dev;
  try {
    const port=await wait(async()=>(await fs.readFile(path.join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0],"debug port");
    const target=await wait(async()=>(await(await fetch('http://127.0.0.1:'+port+'/json/list')).json()).find(z=>z.type==='page'),'target');
    dev=new WebSocket(target.webSocketDebuggerUrl);await new Promise((ok,no)=>{dev.onopen=ok;dev.onerror=no});
    const hits=[],frames=[];let next=0;
    dev.addEventListener('message',ev=>{const m=JSON.parse(ev.data);
      if(m.method==='Network.webSocketHandshakeResponseReceived')hits.push(m.params.response.status);
      if(m.method==='Network.webSocketFrameReceived')frames.push(m.params.response.opcode);
    });
    const cmd=(method,params={})=>new Promise((ok,no)=>{const id=++next;const limit=setTimeout(()=>no(Error(method+' timeout')),6000);
      const listener=e=>{const m=JSON.parse(e.data);if(m.id!==id)return;dev.removeEventListener('message',listener);clearTimeout(limit);
        m.error?no(Error(m.error.message)):ok(m.result);};dev.addEventListener('message',listener);dev.send(JSON.stringify({id,method,params}));});
    const ev=async expression=>(await cmd('Runtime.evaluate',{expression,returnByValue:true})).result.value;
    await cmd('Network.enable');await cmd('Page.enable');
    const nav=await cmd('Page.navigate',{url:page});if(nav.errorText)throw Error('HTTPS launch: '+nav.errorText);
    await wait(()=>ev('document.title==="Quick WSS browser QA" && window.isSecureContext'),'HTTPS QA page trusted without bypass');
    for (const kind of ['chat','stream']) {
      const pt=await ev("(()=>{const r=document.getElementById('"+kind+"').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()");
      await cmd('Input.dispatchMouseEvent',{type:'mousePressed',...pt,button:'left',clickCount:1});await cmd('Input.dispatchMouseEvent',{type:'mouseReleased',...pt,button:'left',clickCount:1});
      const msg=await wait(async()=>{const s=await ev("document.getElementById('out_"+kind+"').textContent");return /^PASS|^FAIL/.test(s)?s:null;}, 'app timeout: '+kind);
      console.log(msg);if(!msg.startsWith('PASS'))throw Error(msg);
    }
    if(hits.filter(x=>x===101).length!==2||!frames.includes(1)||!frames.includes(2))throw Error('101 or native frame evidence missing: '+JSON.stringify({hits,frames}));
    console.log('PASS Chromium trusted HTTPS + two RFC6455 WSS upgrades ('+hits.join(',')+'); text and binary native frames');
  } finally {if(dev)dev.close();if(proc.exitCode===null){proc.kill('SIGTERM');await Promise.race([new Promise(r=>proc.once('exit',r)),sleep(1800)]);if(proc.exitCode===null)proc.kill('SIGKILL');}}
}
main().catch(e=>{console.error(e);process.exitCode=1});
