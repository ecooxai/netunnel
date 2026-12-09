// Browser verifier for the isolated Deno dashboard. No remote destinations.
'use strict';
const {spawn}=require('node:child_process');
const fs=require('node:fs/promises');
const path=require('node:path');
const os=require('node:os');
const [chromium,url]=process.argv.slice(2);
if(!chromium||!/^http:\/\/127[.]0[.]0[.]1:[0-9]+\/$/.test(url||'')){
  console.error('usage: node full_test_browser.cjs CHROMIUM http://127.0.0.1:PORT/');
  process.exit(2);
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function wait(fn,reason){
  const deadline=Date.now()+12500;
  while(Date.now()<deadline){
    try{const value=await fn();if(value)return value;}catch{}
    await sleep(80);
  }
  throw Error(reason);
}
async function main(){
  const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'netunnel-fulltest-browser-'));
  const child=spawn(chromium,["--headless","--disable-gpu","--no-first-run","--no-default-browser-check","--no-proxy-server",
    "--disable-background-networking","--remote-debugging-port=0","--user-data-dir="+tmp,"about:blank"],{stdio:"ignore"});
  let client;
  try{
    const port=await wait(async()=>(await fs.readFile(path.join(tmp,'DevToolsActivePort'),'utf8')).split('\n')[0],'Chromium startup failed');
    const tab=await wait(async()=>(await(await fetch('http://127.0.0.1:'+port+'/json/list')).json()).find(x=>x.type==='page'),'page unavailable');
    client=new WebSocket(tab.webSocketDebuggerUrl);
    await new Promise((ok,fail)=>{client.addEventListener('open',ok,{once:true});client.addEventListener('error',fail,{once:true});});
    let seq=0;
    const requests=[], responses=[], frames=[];
    client.addEventListener("message",ev=>{
      const m=JSON.parse(ev.data);
      if(m.method==="Network.requestWillBeSent")requests.push(m.params.request);
      if(m.method==="Network.responseReceived")responses.push(m.params.response);
      if(m.method==="Network.webSocketFrameReceived")frames.push(m.params);
    });
    function cmd(method,params={}){
      const id=++seq;
      return new Promise((resolve,reject)=>{
        const recv=ev=>{const m=JSON.parse(ev.data);if(m.id!==id)return;
          client.removeEventListener('message',recv);clearTimeout(timeout);
          if(m.error)reject(Error(m.error.message));else resolve(m.result);};
        const timeout=setTimeout(()=>{
          client.removeEventListener('message',recv);reject(Error(method+' timed out'));
        },3500);
        client.addEventListener('message',recv);client.send(JSON.stringify({id,method,params}));
      });
    }
    const ev=async x=>(await cmd('Runtime.evaluate',{expression:x,returnByValue:true})).result?.value;
    await cmd('Network.enable',{maxPostDataSize:0});
    await cmd('Page.navigate',{url});
    try {
      await wait(()=>ev('document.querySelectorAll("#checks li[data-result=pass]").length===5 && '+
           'document.body.innerText.includes("Loopback HTTP response verified")'),'dashboard content or loopback RTT did not pass');
    } catch (e) {
      console.error((await ev('document.body.innerText')).slice(0,2400));
      throw e;
    }
    await wait(()=>frames.some(x=>x.response.opcode===1 && x.response.payloadData.length>0),'no real WebSocket echo');
    if(requests.some(r=>/\/api\/(download|upload)(\?|$)/.test(r.url)))throw Error('bulk test started without a click');
    if(!responses.some(r=>r.url===url&&r.protocol==="http/1.1"&&r.status===200))throw Error('expected actual HTTP/1.1 dashboard');
    const text=await ev('document.body.innerText');
    if(!text.includes("No reverse relay, H2, H3, WebRTC, or WebTransport is configured.")||
       !text.includes("Unavailable in loopback mode"))throw Error('unavailable native features not disclosed');
    // Avoid transporting a 1 MiB request body through DevTools events.
    // Observe fetch URLs while preserving the native request/response path.
    await cmd("Network.disable");
    await ev('(()=>{window.__fullSmokePaths=[];const native=window.fetch.bind(window);'+
      'window.fetch=(...args)=>{window.__fullSmokePaths.push(new URL(args[0],location.href).pathname);return native(...args)};return true})()');
    for(const [button,out,path] of [['download','speed','/api/download'],['upload','upspeed','/api/upload']]){
      await wait(()=>ev('!document.getElementById('+JSON.stringify(button)+').disabled'),button+" did not become clickable");
      await ev('document.getElementById('+JSON.stringify(button)+').click()');
      try {
        await wait(()=>ev('document.getElementById('+JSON.stringify(out)+').textContent.includes("verified")'),button+' SHA-256 click test did not pass');
      } catch(e) {
        console.error("Transfer status: "+await ev('document.getElementById('+JSON.stringify(out)+').textContent'));
        throw e;
      }
      if(!await ev('window.__fullSmokePaths.includes('+JSON.stringify(path)+')'))throw Error('no request after '+button+' click');
      console.log(await ev('document.getElementById('+JSON.stringify(out)+').textContent'));
    }
    console.log('PASS Chromium H1, real WS echo, 5 automatic integrity rows, click-only 1 MiB transfers; native unconfigured clear.');
  } finally {
    if(client)client.close();
    if(child.exitCode===null&&child.signalCode===null){
      child.kill('SIGTERM');await Promise.race([new Promise(r=>child.once('exit',r)),sleep(1500)]);
      if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');
    }
    await fs.rm(tmp,{recursive:true,force:true,maxRetries:3});
  }
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
