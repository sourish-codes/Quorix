"""Loopback peer discovery and authenticated signed-message gossip."""
import json,threading,random,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from http.client import HTTPConnection
from .crypto import canonical,digest
from .ledger import integer,MAX_AMOUNT
from .protocol import valid_vote,validate_proposal

class PeerMailbox:
    def __init__(self,node,validators,chain):
        self.node=node;self.validators=validators;self.chain=chain
        self.messages={};self.lock=threading.Lock();self.received=0;self.sent=0;self.rejected=0;self.dropped=0;self.drop_pct=0;self.delay_ms=0;self.rng=random.Random(0)
        outer=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                try:
                    n=int(self.headers.get("Content-Length","0"))
                    if self.path!="/message" or not 0<n<=1_000_000:raise ValueError("invalid message")
                    self.connection.settimeout(2)
                    raw=self.rfile.read(n)
                    msg=json.loads(raw)
                    if not outer.accept(msg):raise ValueError("invalid authentication")
                    self.send_response(204);self.end_headers()
                except (ValueError,TypeError,KeyError,OSError):
                    outer.rejected+=1
                    self.send_response(400);self.end_headers()
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler);self.server.daemon_threads=True
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":.1},daemon=True);self.thread.start()
    def address(self):return {"host":"127.0.0.1","port":self.server.server_port}
    def valid(self,msg):
        try:
            h,r=msg["height"],msg["round"]
            if not integer(h,1,MAX_AMOUNT) or not integer(r,0,MAX_AMOUNT):return False
            if "phase" in msg:
                return msg["phase"] in {"prevote","precommit"} and valid_vote(msg,self.validators,self.chain,h,r,msg["phase"],msg["value"])
            return validate_proposal(msg,self.validators,self.chain,h,r)
        except (KeyError,TypeError,ValueError):return False
    def accept(self,msg):
        if not self.valid(msg):return False
        ident=digest(msg)
        with self.lock:
            if ident not in self.messages:
                self.messages[ident]=msg;self.received+=len(canonical(msg))
                while len(self.messages)>256:self.messages.pop(next(iter(self.messages)))
        return True
    def configure_impairment(self,drop_pct=0,delay_ms=0,seed=0):
        if not integer(drop_pct,0,50) or not integer(delay_ms,0,120) or not integer(seed,0,2**32-1):raise ValueError("invalid bounded network impairment")
        self.drop_pct=drop_pct;self.delay_ms=delay_ms;self.rng=random.Random(seed+sum(ord(c) for c in self.node))
        return self.stats()
    def gossip(self,msg,addresses):
        if msg.get("node")!=self.node or not self.valid(msg):raise ValueError("cannot gossip another validator's message")
        if not isinstance(addresses,list) or len(addresses)>len(self.validators):raise ValueError("invalid peer list")
        data=canonical(msg);delivered=0
        for address in addresses:
            if address.get("host")!="127.0.0.1" or not integer(address.get("port"),1,65535):raise ValueError("non-loopback peer rejected")
            if address["port"]==self.server.server_port:
                self.accept(msg);continue
            if self.rng.randrange(100)<self.drop_pct:
                self.dropped+=1;continue
            if self.delay_ms:time.sleep(self.rng.uniform(0,self.delay_ms)/1000)
            conn=HTTPConnection("127.0.0.1",address["port"],timeout=2)
            try:
                conn.request("POST","/message",body=data,headers={"Content-Type":"application/json","Content-Length":str(len(data))})
                response=conn.getresponse();response.read()
                if response.status==204:self.sent+=len(data);delivered+=1
            except OSError:pass
            finally:conn.close()
        return delivered
    def inbox(self,height,round_no):
        with self.lock:return [v for v in self.messages.values() if v["height"]==height and v["round"]==round_no]
    def stats(self):
        with self.lock:return {"sent_bytes":self.sent,"received_unique_bytes":self.received,"rejected_messages":self.rejected,"dropped_messages":self.dropped,"drop_pct":self.drop_pct,"delay_ms":self.delay_ms,"inbox_size":len(self.messages)}
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=1)
