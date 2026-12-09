// Optional browser action test of the actual loopback diagnostic buttons.
'use strict';
const {spawn}=require('node:child_process');
const fs=require('node:fs/promises');
const os=require('node:os');
const path=require('node:path');
const [chromium,url]=process.argv.slice(2);
if(!chromium||!/^http:\/\/127[.]0[.]0[.]1:[0-9]+\/$/.test(url||'')){
  console.error('usage: node test_browser.cjs CHROMIUM http://127.0.0.1:PORT/');
  process.exit(2);
}
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
async function wait(f,label){
  for(let i=0;i<100;i++){
    try{const v=await f();if(v)return v;}catch{}
    await sleep(85);
  }
  throw new Error(label);
}
async function run(){
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'netunnel-localbrowser-'));
  const child=spawn(chromium,["--headless","--disable-gpu","--no-first-run","--no-default-browser-check",
    "--disable-background-networking","--no-proxy-server","--remote-debugging-port=0",
    "--user-data-dir="+dir,"about:blank"],{stdio:'ignore'});
  let ws;
  try{
    const port=await wait(async()=>(await fs.readFile(path.join(dir,'DevToolsActivePort'),'utf8')).split('\n')[0],'Chromium DevTools is not ready');
    const tab=await wait(async()=>(await (await fetch('http://127.0.0.1:'+port+'/json/list')).json()).find(z=>z.type==='page'),'page unavailable');
    ws=new WebSocket(tab.webSocketDebuggerUrl);
    await new Promise((ok,no)=>{ws.addEventListener('open',ok,{once:true});ws.addEventListener('error',no,{once:true});});
    let seq=0;
    function cmd(method,params){
      const id=++seq;
      return new Promise((resolve,reject)=>{
        const timeout=setTimeout(()=>reject(new Error(method+' timed out')),3000);
        const receive=(ev)=>{
          const m=JSON.parse(ev.data);if(m.id!==id)return;
          ws.removeEventListener('message',receive);clearTimeout(timeout);
          if(m.error)reject(new Error(m.error.message));else resolve(m.result);
        };
        ws.addEventListener('message',receive);ws.send(JSON.stringify({id,method,params}));
      });
    }
    const ev=async(expr)=>(await cmd('Runtime.evaluate',{expression:expr,returnByValue:true})).result.value;
    await cmd('Page.navigate',{url});
    await wait(()=>ev('document.title==="Netunnel HTTP Test" && typeof act==="function"'),'fixture page not ready');
    for(const [button,result,pattern] of [
      ['ping','request-result',/^Ping: \d+ ms/],
      ['query','request-result',/^Matching raw target:/],
      ['download','transfer-result',/^64 KiB verified/],
      ['upload','transfer-result',/^24 KiB verified/],
    ]){
      await ev('document.getElementById('+JSON.stringify(button)+').click()');
      const output=await wait(async()=>{
        const v=await ev('document.getElementById('+JSON.stringify(result)+').textContent');
        return pattern.test(v)?v:null;
      },button+' did not verify in Chromium');
      console.log(output);
    }
  } finally {
    if(ws)ws.close();
    if(child.exitCode===null){
      child.kill('SIGTERM');await Promise.race([new Promise(r=>child.once('exit',r)),sleep(1500)]);
      if(child.exitCode===null)child.kill('SIGKILL');
    }
    await fs.rm(dir,{recursive:true,force:true,maxRetries:3});
  }
}
run().catch(e=>{console.error(e.message);process.exitCode=1;});
