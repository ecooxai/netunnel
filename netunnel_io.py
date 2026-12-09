"""Fixed-Ruby-origin tunneling helpers. No listener or target is inferred from network input."""
import asyncio
import contextlib
import ipaddress
import socket
import struct
import threading

# Keep length-bounded application data and both TCP half-closes ordered through
# transports which otherwise disconnect both stream directions on the first EOF.
MAX_FRAME = 32768
FIN = 0
ACK = 0xffffffff
MAX_CONNECTIONS = 512
def packet(n): return struct.pack('!I',n)
async def finish(w):
    w.close()
    with contextlib.suppress(OSError, asyncio.TimeoutError): await asyncio.wait_for(w.wait_closed(),2)
async def pipes(*coroutines):
    jobs=[asyncio.create_task(c) for c in coroutines]
    try: await asyncio.gather(*jobs)
    finally:
        for t in jobs: t.cancel()
        await asyncio.gather(*jobs,return_exceptions=True)

async def framed(plainr,plainw,wirer,wirew):
    async def to_wire():
        while True:
            b=await plainr.read(MAX_FRAME)
            wirew.write(packet(len(b))+b);await wirew.drain()
            if not b: break
    async def from_wire():
        fin=ack=False
        while not (fin and ack):
            n=struct.unpack('!I',await wirer.readexactly(4))[0]
            if n==FIN and not fin:
                plainw.write_eof();await plainw.drain()
                wirew.write(packet(ACK));await wirew.drain();fin=True
            elif n==ACK and not ack: ack=True
            elif 0<n<=MAX_FRAME and not fin:
                b=await wirer.readexactly(n);plainw.write(b);await plainw.drain()
            else: raise ValueError('invalid wire frame')
    await pipes(to_wire(),from_wire())

async def passthrough(r1,w1,r2,w2):
    async def pipe(r,w):
        while True:
            b=await r.read(65536)
            if not b: w.write_eof();await w.drain();return
            w.write(b);await w.drain()
    await pipes(pipe(r1,w2),pipe(r2,w1))

async def tcp_listener(addr,port,target,mode):
    active=0
    async def accept(r,w):
        nonlocal active
        if active>=MAX_CONNECTIONS: await finish(w);return
        active+=1;backend=None
        try:
            rr,backend=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',target),8)
            if mode=='encode': await framed(r,w,rr,backend)
            elif mode=='decode': await framed(rr,backend,r,w)
            else: await passthrough(r,w,rr,backend)
        except (OSError,EOFError,ValueError,asyncio.TimeoutError): pass
        finally:
            active-=1
            if backend: await finish(backend)
            await finish(w)
    return await asyncio.start_server(accept,addr,port,limit=2*MAX_FRAME)

class RawUDP(asyncio.DatagramProtocol):
    """Each source gets a connected loopback socket, not a global reply address."""
    def __init__(self,target):
        self.target=target;self.peers={};self.loop=asyncio.get_running_loop();self.timer=None
    def connection_made(self,tr):
        self.tr=tr;self.timer=self.loop.call_later(10,self.expire)
    def remove(self,peer):
        s,_=self.peers.pop(peer);self.loop.remove_reader(s.fileno());s.close()
    def expire(self):
        end=self.loop.time()-60
        for peer,(_,seen) in list(self.peers.items()):
            if seen<end:self.remove(peer)
        self.timer=self.loop.call_later(10,self.expire)
    def datagram_received(self,data,peer):
        if peer not in self.peers:
            if len(self.peers)>=1024:return
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            try: s.setblocking(False);s.connect(('127.0.0.1',self.target))
            except OSError: s.close();return
            self.peers[peer]=(s,self.loop.time())
            self.loop.add_reader(s.fileno(),self.reply,peer)
        s,_=self.peers[peer];self.peers[peer]=(s,self.loop.time())
        try:s.send(data)
        except BlockingIOError:pass
        except OSError:self.remove(peer)
    def reply(self,peer):
        if peer not in self.peers:return
        s,_=self.peers[peer]
        try: data=s.recv(65535)
        except BlockingIOError:return
        except OSError:self.remove(peer);return
        self.peers[peer]=(s,self.loop.time());self.tr.sendto(data,peer)
    def connection_lost(self,exc):
        if self.timer:self.timer.cancel()
        for peer in list(self.peers): self.remove(peer)

class Loop:
    """Run the socket sidecars alongside foreground frp and shut them down together."""
    def __init__(self):
        self.loop=asyncio.new_event_loop()
        self.thread=threading.Thread(target=self.loop.run_forever,daemon=True);self.thread.start()
        self.resources=[]
    def run(self,coro): return asyncio.run_coroutine_threadsafe(coro,self.loop).result(10)
    def tcp(self,addr,port,target,mode):
        s=self.run(tcp_listener(addr,port,target,mode));self.resources.append(s)
        return s.sockets[0].getsockname()[1]
    def close(self):
        async def cleanup():
            for s in self.resources:s.close();await s.wait_closed()
            jobs=[t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in jobs:t.cancel()
            if jobs:await asyncio.gather(*jobs,return_exceptions=True)
        try:self.run(cleanup())
        finally:self.loop.call_soon_threadsafe(self.loop.stop);self.thread.join(3)
        if not self.thread.is_alive():self.loop.close()

async def raw_listeners(p,listen,tcp,udp):
    listen=str(ipaddress.IPv4Address(listen))
    if tcp is None and udp is None:raise ValueError('choose at least one provisioned raw protocol')
    specs=[('tcp',tcp),('udp',udp)]
    for k,v in specs:
        if v is None:continue
        if k not in p['routes']:raise ValueError(k+' not provisioned')
        if v==10000:raise ValueError('port 10000 reserved for management')
        if listen in ('0.0.0.0','127.0.0.1') and v==p['routes'][k]['port']:raise ValueError('choose a different outside port on this address')
    s=d=None
    try:
        if tcp:s=await tcp_listener(listen,tcp,p['routes']['tcp']['port'],'pass')
        if udp:
            d,_=await asyncio.get_running_loop().create_datagram_endpoint(lambda:RawUDP(p['routes']['udp']['port']),local_addr=(listen,udp))
        print('Fixed raw ingress ready: '+', '.join(f'{k} {listen}:{v}' for k,v in specs if v),flush=True)
        await asyncio.Event().wait()
    finally:
        if s:s.close();await s.wait_closed()
        if d:d.close()
