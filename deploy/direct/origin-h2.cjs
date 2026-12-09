// Isolated Node standard-library H2 origin used only by smoke.py --h2.
'use strict';
const {createSecureServer}=require('node:http2');
const {createHash}=require('node:crypto');
const {readFileSync}=require('node:fs');
const [certPath,keyPath,expectedHost]=process.argv.slice(2);
const server=createSecureServer({
  cert:readFileSync(certPath),key:readFileSync(keyPath),minVersion:'TLSv1.2',allowHTTP1:false,
});
server.on('stream',(stream,headers)=>{
  stream.on('error',()=>{});
  if (String(headers[':authority']).split(':',1)[0]!==expectedHost) {
    stream.respond({':status':421});
    stream.end('dedicated host does not match');
    return;
  }
  const hash=createHash('sha256');
  let size=0;
  stream.on('data',chunk=>{
    size+=chunk.length;
    if (size>65536) {stream.destroy();return;}
    hash.update(chunk);
  });
  stream.on('end',()=>{
    if (stream.destroyed) return;
    const body=JSON.stringify({
      method:headers[':method'],target:headers[':path'],body_bytes:size,body_sha256:hash.digest('hex'),
    });
    stream.respond({':status':200,'content-type':'application/json','content-length':Buffer.byteLength(body)});
    stream.end(body);
  });
});
server.listen(0,'127.0.0.1',()=>console.log(server.address().port));
