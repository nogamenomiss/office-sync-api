// Personal relay: VLESS over WebSocket inbound -> HTTPS CONNECT upstream (URnetwork residential exit)
// Env: PORT, RELAY_UUID, UPSTREAM_HOST (token.host), UPSTREAM_PORT, UPSTREAM_SNI (defaults UPSTREAM_HOST)
const http=require('http'),crypto=require('crypto'),tls=require('tls');
const PORT=process.env.PORT||10000, UUID=(process.env.RELAY_UUID||'').replace(/-/g,'').toLowerCase();
const UH=process.env.UPSTREAM_HOST, UP=+(process.env.UPSTREAM_PORT||443), SNI=process.env.UPSTREAM_SNI||UH;
if(!UUID||!UH){console.error('missing RELAY_UUID/UPSTREAM_HOST');process.exit(1)}
const https=require('https');
const UR_KEYS=(process.env.UR_API_KEYS||process.env.UR_API_KEY||'').split(/[\s,;]+/).map(x=>x.trim()).filter(Boolean);
function urBalance(cb){const keys=UR_KEYS;if(!keys.length){console.error('urBalance: no UR_API_KEYS configured');return cb(null)}let done=0,ok=0,agg=null;const finish=()=>{if(++done===keys.length){if(agg)agg.ok_count=ok;cb(agg)}};
 keys.forEach(k=>{let settled=false;const once=()=>{if(!settled){settled=true;finish()}};
 const r=https.request({host:'api.bringyour.com',path:'/subscription/balance',timeout:5000,headers:{Authorization:'Bearer '+k}},resp=>{let d='';resp.on('data',c=>d+=c);resp.on('end',()=>{try{const b=JSON.parse(d);const start=b&&(b.start_balance_byte_count||b.startBalanceByteCount);const bal=b&&(b.balance_byte_count!=null?b.balance_byte_count:b.balanceByteCount);if(start){if(!agg)agg={start_balance_byte_count:0,balance_byte_count:0,active_transfer_balances:b.active_transfer_balances};agg.start_balance_byte_count+=start;agg.balance_byte_count+=(bal||0);ok++;}else console.error('urBalance: unexpected response status',resp.statusCode,'keys',b?Object.keys(b):null);}catch(e){console.error('urBalance: non-JSON/error response status',resp.statusCode)} once();})});
 r.on('timeout',()=>{console.error('urBalance: timeout');r.destroy();once()});
 r.on('error',e=>{console.error('urBalance: request error',e.code||e.message);once()});r.end();});}
const server=http.createServer((req,res)=>{
 const u=new URL(req.url,'http://x');
 if(u.pathname==='/sub'){
   if(!process.env.SUB_TOKEN||u.searchParams.get('token')!==process.env.SUB_TOKEN){res.writeHead(404);return res.end()}
   const cfg=Buffer.from(process.env.SUB_CONFIG_B64||'','base64');
   return urBalance(b=>{
     const h={'content-type':'text/yaml; charset=utf-8','profile-update-interval':'1','profile-title':'base64:'+Buffer.from('UR家宽').toString('base64')};
     // subscription-userinfo must always be present for Clash quota display.
     // Live aggregate when balance API works; otherwise fallback to the known
     // free-tier allowance: 30 GiB/day per account (UR_ACCOUNT_COUNT, default 3),
     // resetting 01:00 UTC daily. Fallback is an estimate, logged as such.
     const GIB=1073741824;
     let total,used,exp;
     if(b&&b.start_balance_byte_count){
       total=b.start_balance_byte_count; used=Math.max(0,total-(b.balance_byte_count||0));
       const missing=UR_KEYS.length-(b.ok_count||UR_KEYS.length);
       if(missing>0){total+=missing*30*GIB;console.error('urBalance: partial, fallback +30GiB x',missing,'failed accounts (estimate)')}
       exp=b.active_transfer_balances&&b.active_transfer_balances[0]?Math.floor(Date.parse(b.active_transfer_balances[0].end_time)/1000):0;
     }else{
       const n=UR_KEYS.length||+(process.env.UR_ACCOUNT_COUNT||3);
       total=n*30*GIB; used=0;
       const now=new Date(), next=Date.UTC(now.getUTCFullYear(),now.getUTCMonth(),now.getUTCDate(),1,0,0);
       exp=Math.floor((next>now.getTime()?next:next+86400000)/1000);
       console.error('urBalance: fallback quota header',n,'accounts x 30GiB (estimate)');
     }
     h['subscription-userinfo']=`upload=0; download=${used}; total=${total}; expire=${exp}`;
     res.writeHead(200,h);res.end(cfg);
   });
 }
 res.writeHead(200,{'content-type':'text/plain'});res.end('ok\n')});
server.on('upgrade',(req,socket)=>{
  const key=req.headers['sec-websocket-key']; if(!key)return socket.destroy();
  const accept=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
  let buf=Buffer.alloc(0), frags=[], started=false, upstream=null, pending=[];
  function sendFrame(data){ // binary, unmasked
    const len=data.length; let head;
    if(len<126){head=Buffer.from([0x82,len])}
    else if(len<65536){head=Buffer.alloc(4);head[0]=0x82;head[1]=126;head.writeUInt16BE(len,2)}
    else{head=Buffer.alloc(10);head[0]=0x82;head[1]=127;head.writeBigUInt64BE(BigInt(len),2)}
    socket.write(Buffer.concat([head,data]));
  }
  function fail(){try{socket.destroy()}catch(e){} try{upstream&&upstream.destroy()}catch(e){}}
  function handlePayload(payload){
    if(started){ if(upstream&&upstream.writable)upstream.write(payload); else pending.push(payload); return; }
    // VLESS: ver(1) uuid(16) addonsLen(1) addons cmd(1) port(2) addrType(1) addr...
    if(payload.length<24||payload[0]!==0)return fail();
    const uuid=payload.subarray(1,17).toString('hex'); if(uuid!==UUID)return fail();
    let off=17; const alen=payload[off++]; off+=alen;
    const cmd=payload[off++]; if(cmd!==1)return fail(); // TCP only
    const port=payload.readUInt16BE(off); off+=2;
    const atype=payload[off++]; let host;
    if(atype===1){host=[...payload.subarray(off,off+4)].join('.');off+=4}
    else if(atype===2){const l=payload[off++];host=payload.subarray(off,off+l).toString();off+=l}
    else if(atype===3){const parts=[];for(let i=0;i<8;i++)parts.push(payload.readUInt16BE(off+i*2).toString(16));host=parts.join(':');off+=16}
    else return fail();
    const rest=payload.subarray(off); started=true;
    upstream=tls.connect({host:UH,port:UP,servername:SNI},()=>{
      upstream.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\nProxy-Connection: keep-alive\r\n\r\n`);
    });
    let headBuf=Buffer.alloc(0), tunneled=false;
    upstream.on('data',d=>{
      if(!tunneled){
        headBuf=Buffer.concat([headBuf,d]);
        const idx=headBuf.indexOf('\r\n\r\n'); if(idx<0)return;
        const head=headBuf.subarray(0,idx).toString();
        if(!/^HTTP\/1\.[01] 200/.test(head))return fail();
        tunneled=true; sendFrame(Buffer.from([0,0])); // VLESS response
        if(rest.length)upstream.write(rest);
        for(const p of pending)upstream.write(p); pending=[];
        const tail=headBuf.subarray(idx+4); if(tail.length)sendFrame(tail);
      } else sendFrame(d);
    });
    upstream.on('error',fail); upstream.on('close',()=>{try{socket.end()}catch(e){}});
  }
  socket.on('data',chunk=>{
    buf=Buffer.concat([buf,chunk]);
    while(true){
      if(buf.length<2)return;
      const fin=buf[0]&0x80, op=buf[0]&0x0f, masked=buf[1]&0x80; let len=buf[1]&0x7f, off=2;
      if(len===126){if(buf.length<4)return;len=buf.readUInt16BE(2);off=4}
      else if(len===127){if(buf.length<10)return;len=Number(buf.readBigUInt64BE(2));off=10}
      let mask=null; if(masked){if(buf.length<off+4)return;mask=buf.subarray(off,off+4);off+=4}
      if(buf.length<off+len)return;
      let payload=Buffer.from(buf.subarray(off,off+len)); buf=buf.subarray(off+len);
      if(mask)for(let i=0;i<payload.length;i++)payload[i]^=mask[i%4];
      if(op===8)return fail();
      if(op===9){ // ping -> pong
        const h=Buffer.from([0x8a,payload.length]); socket.write(Buffer.concat([h,payload])); continue;
      }
      if(op===0||op===1||op===2){
        frags.push(payload);
        if(fin){const full=Buffer.concat(frags);frags=[];handlePayload(full)}
      }
    }
  });
  socket.on('error',fail);
});
server.listen(PORT,()=>console.log('relay listening',PORT));
