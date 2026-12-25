"""Bounded validator-driven consensus experiment over authenticated peer gossip.

One-height jobs start with a common configuration and submitted transaction batch.
Each validator independently runs local timeouts and observes its own peer inbox;
the lab may configure partitions and faults, but never chooses individual votes.
This is an experimental partially synchronous local protocol, not a formal proof.
"""
from collections import defaultdict
import time
from .protocol import leader,check_certificate,validate_proposal
from .ledger import validate_block

class AutonomousRound:
    def __init__(self,node,peer):
        self.node=node;self.peer=peer;self.running=False;self.events=[]
    def start(self,height,start_round,txs,addresses,max_rounds=5,timeout_ms=350,malicious=False):
        if self.running:raise ValueError("autonomous job already running")
        if self.node.tip()[0]!=height-1:raise ValueError("validator not synchronized to requested height")
        if not 1<=max_rounds<=12 or not 150<=timeout_ms<=2000:raise ValueError("job bounds exceeded")
        self.height=height;self.initial_round=start_round;self.round=start_round;self.end_round=start_round+max_rounds;self.txs=txs;self.addresses=addresses
        self.base=timeout_ms/1000;self.malicious=malicious;self.running=True;self.committed=False;self.error=None;self.events=[]
        self.stage="proposal";self.sent_proposal=False;self.cert=None;self.started=time.monotonic();self.deadline=self.started+self.base
        self.record("round","Entered independent round")
        return self.status()
    def record(self,kind,detail,**kwargs):
        self.events.append(dict(kind=kind,detail=f"{self.node.node}: {detail}",node=self.node.node,height=self.height,round=self.round,**kwargs))
        self.events=self.events[-160:]
    def status(self):
        return {"node":self.node.node,"running":self.running,"height":getattr(self,"height",None),"round":getattr(self,"round",None),"stage":getattr(self,"stage",None),"committed":getattr(self,"committed",False),"error":getattr(self,"error",None),"events":self.events}
    def stop(self):
        self.running=False
        return self.status()
    def _deadline(self):
        self.deadline=time.monotonic()+min(2.5,self.base*(1+0.45*(self.round-self.initial_round)))
        # Never allow negative/near-zero timeout even for shorter configured runs.
        self.deadline=max(self.deadline,time.monotonic()+self.base)
    def _gossip(self,message,addresses=None):
        self.peer.gossip(message,self.addresses if addresses is None else addresses)
    def _received(self,r):
        return self.peer.inbox(self.height,r)
    def _proposals(self,r):
        seen={}
        for p in self._received(r):
            if "block" not in p or not validate_proposal(p,self.node.validators,self.node.chain,self.height,r):continue
            try:
                h,parent,state=self.node.tip()
                validate_block(p["block"],self.node.chain,h+1,parent,state)
                seen[p["block"]["hash"]]=p
            except (ValueError,KeyError,TypeError):continue
        return seen
    def _cert(self,r,phase,proposals):
        groups=defaultdict(dict)
        for v in self._received(r):
            if v.get("phase")==phase and v.get("value") in proposals:groups[v["value"]][v["node"]]=v
        for value,group in groups.items():
            vs=list(group.values())
            if check_certificate(vs,self.node.validators,self.node.chain,self.height,r,phase,value):return proposals[value]["block"],vs
        return None,[]
    def _advance(self):
        self.round+=1
        if self.round>=self.end_round:
            self.running=False;self.stage="timeout";self.record("timeout","Autonomous job exhausted its local round limit");return
        self.stage="proposal";self.sent_proposal=False;self._deadline();self.record("round","Local timeout; rotating proposer")
    def tick(self):
        if not self.running:return
        try:self._tick()
        except Exception as exc:
            self.error=f"{type(exc).__name__}: {exc}";self.running=False;self.record("error",self.error)
    def _tick(self):
        # Decisions depend on certified peer messages, not coordinator-issued votes.
        # Scan earlier locally observed rounds too; a delayed commit certificate is valid.
        for r in range(max(0,self.round-12),self.round+1):
            p=self._proposals(r);b,c=self._cert(r,"precommit",p)
            if b is not None:
                self.node.commit(b,r,c);self.cert=c;self.committed=True;self.running=False;self.stage="committed";self.record("commit",f"Verified {len(c)} precommits and committed block",hash=b["hash"]);return
        now=time.monotonic()
        if self.stage=="proposal":
            if not self.sent_proposal and leader(self.node.validators,self.height,self.round)==self.node.node:
                p=self.node.proposal(self.round,self.txs)
                if self.malicious and self.txs:
                    alt=self.node.proposal(self.round,self.txs,True)
                    if alt["block"]["hash"]!=p["block"]["hash"]:
                        mitad=max(1,len(self.addresses)//2)
                        self._gossip(p,self.addresses[:mitad]);self._gossip(alt,self.addresses[mitad:]);self.record("evidence","Injected conflicting signed proposals")
                    else:self._gossip(p)
                else:self._gossip(p)
                self.sent_proposal=True;self.record("proposal","Broadcast signed proposal")
            p=self._proposals(self.round)
            # A deterministic selection for equivocation; the first valid proposal observed is the
            # only one an honest validator votes on in this round.
            if p or now>=self.deadline:
                candidate=next(iter(p.values()),None);v=self.node.prevote(self.round,candidate);self._gossip(v)
                self.record("prevote",f"Signed local prevote {str(v['value'])[:12]}",value=v["value"])
                self.stage="prevote";self._deadline()
        elif self.stage=="prevote":
            proposals=self._proposals(self.round);b,c=self._cert(self.round,"prevote",proposals)
            if b is not None or now>=self.deadline:
                v=self.node.precommit(self.round,b,c);self._gossip(v)
                self.record("precommit",f"Signed local precommit {str(v['value'])[:12]}",value=v["value"])
                self.stage="precommit";self._deadline()
        elif self.stage=="precommit" and now>=self.deadline:self._advance()
