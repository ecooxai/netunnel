#!/usr/bin/env python3
"""Isolated stdlib smoke for the private-only Deno fixture; never uses live origins."""
from contextlib import closing
import base64,hashlib,http.client,json,os,pathlib,secrets,shutil,socket,subprocess,sys,tempfile,time,struct,io,wave
ORIGIN="https://relay.example.com"
ROOT=pathlib.Path(__file__).resolve().parents[2]
DENO=os.getenv("DENO") or shutil.which("deno") or str(pathlib.Path.home()/".deno/bin/deno")
def reserve():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
def request(port,method,path,data=None,headers=None):
    with closing(http.client.HTTPConnection("127.0.0.1",port,timeout=4)) as c:
        c.request(method,path,data,headers or {});r=c.getresponse()
        return r.status,dict((k.lower(),v) for k,v in r.getheaders()),r.read()
def bodytest(p,typ,data,case):
    target="/api/echo/a%2Fb//%E9%9B%AA/end/?x=&x=1;2&plus=+&pct=%2b&bare&q="+case
    status,_,b=request(p,"POST",target,data,{"Origin":ORIGIN,"Content-Type":typ})
    d=json.loads(b);assert status==200 and d==dict(target=target,method="POST",type=typ,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()),(status,d)
def websocket(port):
    nonce=base64.b64encode(secrets.token_bytes(16)).decode()
    with socket.create_connection(("127.0.0.1",port),timeout=4) as s:
        s.settimeout(4);f=s.makefile("rb")
        req=f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {nonce}\r\nSec-WebSocket-Version: 13\r\nOrigin: {ORIGIN}\r\n\r\n"
        s.sendall(req.encode()); assert b"101 " in f.readline()
        hdr={}
        while True:
            line=f.readline()
            if line==b"\r\n":break
            k,v=line.split(b":",1);hdr[k.lower()]=v.strip()
        assert hdr[b"sec-websocket-accept"]==base64.b64encode(hashlib.sha1((nonce+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        def send(op,payload):
            mask=secrets.token_bytes(4); body=bytes([len(payload)|128]) if len(payload)<126 else b"\xfe"+struct.pack(">H",len(payload))
            s.sendall(bytes([128|op])+body+mask+bytes(v^mask[i%4] for i,v in enumerate(payload)))
        for i in range(2):
            val=("rtt-"+str(i)+"-"+secrets.token_hex(4)).encode();send(1,val)
            assert f.read(2)==bytes([129,len(val)]) and f.read(len(val))==val
        send(1,b"x"*257);assert f.read(1)==b"\x88"
def main():
    p=reserve()
    with tempfile.TemporaryDirectory() as temp:
        t=pathlib.Path(temp);(t/"demo/origin").mkdir(parents=True);(t/"demo/public").mkdir();shutil.copy(ROOT/"demo/origin/main.ts",t/"demo/origin/main.ts");(t/"demo/public/index.html").write_text("<title>Origin smoke</title>")
        (t/"demo/origin/conf.json").write_text(json.dumps({"h3PingUrl":ORIGIN+":19443/api/ping"}))
        cmd=[DENO,"run","--no-prompt",f"--allow-net=127.0.0.1:{p}","--allow-read=demo/public,demo/origin","demo/origin/main.ts","--port",str(p),"--public-origin",ORIGIN,"--config","demo/origin/conf.json"]
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,cwd=t,start_new_session=True)
        try:
            for _ in range(80):
                if proc.poll() is not None:raise RuntimeError(proc.stdout.read())
                try:
                    if request(p,"GET","/health")[0]==200:break
                except OSError:time.sleep(.1)
            assert request(p,"GET","/")[0:3:2]==(200,b"<title>Origin smoke</title>")
            assert request(p,"GET","/main.ts")[0]==404 and request(p,"GET","/../origin/main.ts")[0]==404
            assert request(p,"GET","/api/ping",None,{"Origin":"https://example.invalid"})[0]==403
            assert request(p,"GET","/api/ping?x=1%2f&x=&y=+")[2]==b'{"ok":true,"target":"/api/ping?x=1%2f&x=&y=+"}'
            assert json.loads(request(p,"GET","/api/advanced")[2])["h3PingUrl"]==ORIGIN+":19443/api/ping"
            url="/api/echo/a%2Fb//tail/%E9%9B%AA/?z=1;2&z=2&b=&c&plus=+&pct=%2b";assert json.loads(request(p,"GET",url)[2])["target"]==url
            png=base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0v8AAAAASUVORK5CYII=")
            audio=io.BytesIO()
            with wave.open(audio,"wb") as w:w.setnchannels(1);w.setsampwidth(1);w.setframerate(8000);w.writeframes(b"\x80"*16)
            bodytest(p,"image/png",png,"image");bodytest(p,"audio/wav",audio.getvalue(),"wav")
            st,headers,buf=request(p,"GET","/api/download"); assert st==200 and len(buf)==1048576 and hashlib.sha256(buf).hexdigest()==headers["x-content-sha256"];print("Download SHA-256:",headers["x-content-sha256"])
            assert json.loads(request(p,"POST","/api/upload",buf,{"Origin":ORIGIN})[2])["sha256"]==headers["x-content-sha256"]
            assert request(p,"POST","/api/echo",b"x"*65537)[0]==413
            assert request(p,"POST","/api/upload",b"x"*1048577)[0]==413
            websocket(p)
            print("PASS: static isolation, exact paths/queries, synthetic PNG/WAV bodies, caps + origin rejection, 1 MiB both ways, standard WebSocket handshake + two warm echoes + oversized message rejected")
        finally:
            proc.terminate()
            try:proc.wait(3)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=="__main__":main()
