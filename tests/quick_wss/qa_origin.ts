// A pair of deterministic loopback WebSocket applications for release QA.
const [kind, port] = Deno.args;
if (kind !== "chat" && kind !== "stream") throw Error("unknown fixture");
Deno.serve({hostname:"127.0.0.1", port:Number(port)}, req=>{
  if(req.headers.get("upgrade")?.toLowerCase()!=="websocket") return new Response("quick qa "+kind);
  const u = new URL(req.url);
  if(u.pathname !== "/"+kind || u.search !== "?mode=echo&v=two&v=one") return new Response("wrong app or query", {status:404});
  const {response,socket} = Deno.upgradeWebSocket(req);
  socket.binaryType="arraybuffer";
  socket.onopen=()=>{ socket.send("ready:"+kind); };
  socket.onmessage=(e)=>{
    if (kind === "chat" && typeof e.data==="string") socket.send("chat says: "+e.data);
    else if (kind === "stream" && e.data instanceof ArrayBuffer) {
      const a=new Uint8Array(e.data);socket.send(Uint8Array.from(a,b=>b^0x5a));
    } else socket.close(1003,"wrong type");
  };
  return response;
});
