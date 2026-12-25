"""Controlled distributed-consensus laboratory and mempool.

Four separate validator processes by default. The lab routes signed protocol
messages and deliberately controls connectivity for reproducible fault tests.
The coordinator never signs a validator's votes. All keys are test-network keys.
"""
import json,os,random,time,uuid
from pathlib import Path
from collections import defaultdict
from .crypto import keypair,canonical,merkle_proof,digest,pubkey
from .ledger import make_tx,apply_tx,txid,MAX_TX,state_proof
from .protocol import leader,quorum,check_certificate
from .workers import ProcessValidator
from .node import Validator
from .governance import proposal as membership_proposal,verify_approvals
from .epoch import transition_body,next_chain,verify_transition

def atomic_write(p,value):
    tmp=p.with_suffix(p.suffix+".tmp")
    with tmp.open("w",encoding="utf-8") as f:
        f.write(canonical(value).decode());f.flush();os.fsync(f.fileno())
    os.replace(tmp,p)

class InlineValidator:
    def __init__(self,params):self.params=params;self.node=None;self.start()
    def start(self):
        if self.node is None:self.node=Validator(**self.params)
    def stop(self,hard=False):
        if self.node:self.node.close();self.node=None
    def call(self,method,*args):
        if self.node is None:raise RuntimeError("offline")
        return getattr(self.node,method)(*args)

class Lab:
    def __init__(self,root,processes=True,seed=0):
        self.base=Path(root);self.base.mkdir(parents=True,exist_ok=True);self.root=self.base;self.epoch_paths=[]
        pointer=self.base/"active_epoch.json"
        if pointer.exists():
            self.epoch_paths=json.loads(pointer.read_text())["epochs"]
            previous=json.loads((self.base/"network.json").read_text())
            trusted={n:k["public"] for n,k in previous["validators"].items()};chain=previous["chain"]
            for name in self.epoch_paths:
                if not isinstance(name,str) or not name.startswith("epoch-") or len(name)!=70 or any(c not in "0123456789abcdef" for c in name[6:]):raise ValueError("invalid epoch directory")
                candidate=self.base/"epochs"/name
                record=json.loads((candidate/"transition.json").read_text());config=json.loads((candidate/"network.json").read_text())
                if not verify_transition(record,trusted,chain) or name!="epoch-"+digest(record["body"]) or config["chain"]!=record["next_chain"] or {n:k["public"] for n,k in config["validators"].items()}!=record["body"]["new_validators"] or config.get("initial_state")!=record["snapshot"]["state"]:raise ValueError("untrusted epoch transition")
                trusted=record["body"]["new_validators"];chain=record["next_chain"];self.root=candidate
        self.config_path=self.root/"network.json";self.progress_path=self.root/"progress.json"
        if self.config_path.exists(): self.cfg=json.loads(self.config_path.read_text(encoding="utf-8"))
        else:
            self.cfg={"chain":"quorix-"+uuid.uuid4().hex,"validators":{},"wallets":{}}
            for category,ids in (("validators",["V1","V2","V3","V4"]),("wallets",["alice","bob","carol","dave"])):
                for ident in ids:
                    secret,public=keypair();self.cfg[category][ident]={"secret":secret,"public":public}
            atomic_write(self.config_path,self.cfg)
        self.chain=self.cfg["chain"];self.processes=processes;self.pool_path=self.root/"mempool.json";self.governance_path=self.root/"governance.json";self.governance=json.loads(self.governance_path.read_text()) if self.governance_path.exists() else []
        self.public={n:k["public"] for n,k in self.cfg["validators"].items()}
        wallets={n:k["public"] for n,k in self.cfg["wallets"].items()}
        self.candidate_path=self.root/"candidate_keys.json";self.candidate_keys=json.loads(self.candidate_path.read_text()) if self.candidate_path.exists() else {}
        self.nodes={};self.offline=set();self.partition=False;self.malicious=None;self.impairment={"drop_pct":0,"delay_ms":0,"seed":0}
        self.mempool=[];self.trace=[];self.metrics=[];self.evidence=[];self.rounds=0;self.bytes=0;self.rng=random.Random(seed)
        cls=ProcessValidator if processes else InlineValidator
        try:
            for n,k in self.cfg["validators"].items():
                self.nodes[n]=cls(dict(path=str(self.root/f"{n}.db"),node=n,secret=k["secret"],validators=self.public,wallets=wallets,chain=self.chain,initial_state=self.cfg.get("initial_state")))
            self.sync()
            saved=json.loads(self.progress_path.read_text()) if self.progress_path.exists() else {}
            self.next_height=self.best()["height"]+1
            self.next_round=saved.get("round",0) if saved.get("height")==self.next_height else 0
            if self.pool_path.exists():
                state=self.state()
                for pending in json.loads(self.pool_path.read_text()):
                    try:state=apply_tx(state,pending,self.chain);self.mempool.append(pending)
                    except ValueError:pass
            atomic_write(self.pool_path,self.mempool)
        except Exception:
            self.close();raise
    def close(self):
        for n in self.nodes.values():n.stop()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def call(self,n,method,*args):
        return self.nodes[n].call(method,*args)
    def statuses(self):
        return [dict(node=n,online=False) if n in self.offline else dict(self.call(n,"status"),online=True) for n in sorted(self.nodes)]
    def best(self):
        active=[s for s in self.statuses() if s["online"]]
        if not active:raise ValueError("all validators offline")
        height=max(s["height"] for s in active);tips=[s for s in active if s["height"]==height]
        if len({s["hash"] for s in tips})!=1:raise RuntimeError("SAFETY VIOLATION: conflicting finalized tips")
        return min(tips,key=lambda s:s.get("checkpoint_height",0))
    def state(self):
        return self.call(self.best()["node"],"state")
    def history(self):
        return self.call(self.best()["node"],"blocks",1)
    def sync(self):
        if self.partition:return
        best=self.best()
        for status in self.statuses():
            if not status["online"] or status["height"]==best["height"]:continue
            rows=self.call(best["node"],"blocks",status["height"]+1)
            if not rows or [r["block"]["header"]["height"] for r in rows]!=list(range(status["height"]+1,best["height"]+1)):
                self.call(status["node"],"install_snapshot",self.call(best["node"],"certified_snapshot"))
            else:
                for b in rows:self.call(status["node"],"commit",b["block"],b["round"],b["certificate"])
            self.event("sync",f'{status["node"]} caught up to height {best["height"]}',node=status["node"])
    def event(self,kind,detail,**data):
        self.trace.append({"seq":len(self.trace)+1+(self.trace[-1]["seq"]-len(self.trace) if self.trace else 0),"kind":kind,"detail":detail,**data})
        self.trace=self.trace[-600:]
    def submit(self,sender,kind,args):
        if sender not in self.cfg["wallets"]:raise ValueError("unknown synthetic account")
        if len(self.mempool)>=256:raise ValueError("mempool full")
        state=self.state()
        for pending in self.mempool:state=apply_tx(state,pending,self.chain)
        nonce=state["accounts"][sender]["nonce"]+1
        tx=make_tx(self.cfg["wallets"][sender]["secret"],self.chain,sender,nonce,kind,args)
        apply_tx(state,tx,self.chain)
        self.mempool.append(tx);atomic_write(self.pool_path,self.mempool);self.event("transaction",f"Queued {kind} by {sender}",txid=txid(tx))
        return tx
    def fault(self,name,node=None):
        if name=="partition":
            self.partition=True;self.event("fault","Network split into two groups of two")
        elif name=="heal":
            self.partition=False;self.malicious=None;self.impairment={"drop_pct":0,"delay_ms":0,"seed":0}
            for ident in sorted(self.offline):self.nodes[ident].start()
            self.offline.clear()
            if self.processes:self.configure_impairment(0,0,0)
            self.sync();self.event("recovery","All validators connected; certified history synchronized")
        elif name in {"crash","restart","fast_sync","equivocate"}:
            if node not in self.nodes:raise ValueError("unknown validator")
            if name=="crash":
                if node not in self.offline and len(self.offline)==3:raise ValueError("at least one validator must remain")
                self.nodes[node].stop(hard=True);self.offline.add(node);self.event("fault",f"{node} process terminated",node=node)
            elif name in {"restart","fast_sync"}:
                if name=="fast_sync" and self.partition:raise ValueError("heal partition before checkpoint sync")
                if node in self.offline:
                    self.nodes[node].start();self.offline.remove(node)
                    if self.processes:self.call(node,"configure_impairment",self.impairment["drop_pct"],self.impairment["delay_ms"],self.impairment["seed"])
                if name=="fast_sync":
                    snapshot=self.call(self.best()["node"],"certified_snapshot");self.call(node,"install_snapshot",snapshot)
                    self.event("checkpoint",f"{node} independently verified and installed checkpoint height {snapshot['header']['height']}",node=node)
                else:self.sync();self.event("recovery",f"{node} restarted",node=node)
            else:
                self.malicious=node;self.event("fault",f"{node} configured to equivocate in lab",node=node)
        elif name=="clear_equivocation":self.malicious=None;self.event("recovery","Equivocation disabled")
        else:raise ValueError("unknown fault")
        return self.status()
    def configure_impairment(self,drop_pct,delay_ms,seed=0):
        if not self.processes:raise ValueError("network impairment requires process validators")
        if type(drop_pct) is not int or not 0<=drop_pct<=50 or type(delay_ms) is not int or not 0<=delay_ms<=120 or type(seed) is not int or not 0<=seed<=2**32-1:raise ValueError("invalid bounded network impairment")
        self.impairment={"drop_pct":drop_pct,"delay_ms":delay_ms,"seed":seed}
        for n in self.nodes:
            if n not in self.offline:self.call(n,"configure_impairment",drop_pct,delay_ms,seed)
        self.event("network",f"Configured {drop_pct}% seeded message loss and up to {delay_ms} ms jitter")
        return self.status()
    def _group(self):
        members=sorted(self.nodes);groups=[members[:len(members)//2],members[len(members)//2:]] if self.partition else [members]
        return [[n for n in g if n not in self.offline] for g in groups]
    def _deliver(self,message,num=1):
        if message is not None:self.bytes+=len(canonical(message))*num
    def _gossip(self,sender,message,group):
        if self.processes and message is not None:
            addresses=[self.call(n,"address") for n in group]
            self.call(sender,"gossip",message,addresses)
    def _received(self,node,message,height,round_no):
        return not self.processes or message is None or message in self.call(node,"inbox",height,round_no)
    def round(self):
        if not self.partition:self.sync()
        height=self.best()["height"]+1
        if height!=self.next_height:self.next_height=height;self.next_round=0
        r=self.next_round;self.next_round+=1
        atomic_write(self.progress_path,{"height":height,"round":self.next_round})
        self.rounds+=1;start=time.perf_counter();before_bytes=self.bytes
        proposer=leader(self.public,height,r)
        self.event("round",f"Height {height}, round {r}: {proposer} selected",height=height,round=r,proposer=proposer)
        groups=self._group();decision=None;all_votes=[];certs=[];all_proposals=[]
        for group in groups:
            if not group:continue
            proposals={}
            if proposer in group and self.call(proposer,"status")["height"]==height-1:
                try:
                    p=self.call(proposer,"proposal",r,self.mempool[:MAX_TX]);all_proposals.append(p)
                    for n in group:proposals[n]=p
                    if self.malicious==proposer and self.mempool:
                        alt=self.call(proposer,"proposal",r,self.mempool[:MAX_TX],True)
                        if alt["block"]["hash"]!=p["block"]["hash"]:
                            all_proposals.append(alt)
                            for n in group[len(group)//2:]:proposals[n]=alt
                            self.evidence.append({"type":"proposal_equivocation","a":p,"b":alt,"height":height,"round":r})
                            self.event("evidence",f"Conflicting proposals signed by {proposer}",height=height,round=r)
                except ValueError as exc:self.event("proposal_rejected",str(exc),height=height,round=r)
            votes=[];blocks={p["block"]["hash"]:p["block"] for p in proposals.values()}
            order=group[:];self.rng.shuffle(order)
            for n,p in proposals.items():self._gossip(proposer,p,[n])
            for n in order:
                if self.call(n,"status")["height"]!=height-1:continue
                p=proposals.get(n);self._deliver(p)
                if not self._received(n,p,height,r):p=None
                v=self.call(n,"prevote",r,p)
                votes.append(v);all_votes.append(v);self._deliver(v,len(group)-1);self._gossip(n,v,group)
                self.event("prevote",f"{n} prevote {'nil' if v['value'] is None else v['value'][:10]}",height=height,round=r,node=n,value=v["value"])
                if self.malicious==n:
                    conflicting=None if v["value"] is not None else next(iter(blocks),None)
                    if conflicting!=v["value"]:
                        bad=self.call(n,"equivocate",height,r,"prevote",conflicting)
                        self.evidence.append({"type":"vote_equivocation","a":v,"b":bad,"height":height,"round":r})
                        self._deliver(bad,1);self._gossip(n,bad,group[:1]);self.event("evidence",f"{n} signed conflicting prevotes",height=height,round=r)
            # Deduplicate by signer, and only form a certificate for a single hash.
            # Equivocation proof is retained; the extra conflicting vote cannot count twice.
            by_value=defaultdict(list)
            for v in votes:by_value[v["value"]].append(v)
            approved=None;proof=[]
            for val,vs in by_value.items():
                if val in blocks and check_certificate(vs,self.public,self.chain,height,r,"prevote",val):approved=blocks[val];proof=vs;break
            precommits=[]
            for n in order:
                if self.call(n,"status")["height"]!=height-1:continue
                self._deliver(proof)
                local_proof=[v for v in proof if self._received(n,v,height,r)]
                v=self.call(n,"precommit",r,approved,local_proof)
                all_votes.append(v);precommits.append(v);self._deliver(v,len(group)-1);self._gossip(n,v,group)
                self.event("precommit",f"{n} precommit {'nil' if v['value'] is None else v['value'][:10]}",height=height,round=r,node=n,value=v["value"])
            if approved:
                certificate=[v for v in precommits if v["value"]==approved["hash"]]
                if check_certificate(certificate,self.public,self.chain,height,r,"precommit",approved["hash"]):
                    committed_nodes=[]
                    for n in group:
                        local_cert=[v for v in certificate if self._received(n,v,height,r)]
                        self._deliver(certificate)
                        if check_certificate(local_cert,self.public,self.chain,height,r,"precommit",approved["hash"]):
                            self.call(n,"commit",approved,r,local_cert);committed_nodes.append(n)
                    if committed_nodes:
                        if decision and decision["hash"]!=approved["hash"]:raise RuntimeError("conflicting commit certificates")
                        decision=approved;certs=certificate
                        self.event("commit",f"Finalized block {height} with {len(certificate)} signed precommits",height=height,round=r,hash=approved["hash"])
        elapsed=(time.perf_counter()-start)*1000
        tx_count=0
        if decision:
            committed={txid(t) for t in decision["transactions"]};tx_count=len(committed)
            self.mempool=[t for t in self.mempool if txid(t) not in committed]
            atomic_write(self.pool_path,self.mempool)
            self.next_height=height+1;self.next_round=0
            atomic_write(self.progress_path,{"height":self.next_height,"round":0})
            if not self.partition:self.sync()
        else:self.event("timeout",f"Round {r} ended without commit; next proposer will rotate",height=height,round=r)
        result={"height":height,"round":r,"leader":proposer,"committed":bool(decision),"hash":decision["hash"] if decision else None,"certificate":certs,"votes":all_votes,"proposals":all_proposals,"transactions":tx_count,"duration_ms":round(elapsed,3),"message_bytes":self.bytes-before_bytes}
        self.metrics.append({k:v for k,v in result.items() if k not in {"proposals","votes","certificate"}});self.metrics=self.metrics[-1000:]
        return result
    def autonomous(self,max_rounds=5,timeout_ms=350):
        """Initiate one height; isolated validators independently decide votes/rounds."""
        if not self.processes:raise ValueError("autonomous mode requires process validators")
        if type(max_rounds) is not int or not 1<=max_rounds<=8 or type(timeout_ms) is not int or not 150<=timeout_ms<=1500:raise ValueError("invalid autonomous job bounds")
        if not self.partition:self.sync()
        height=self.best()["height"]+1
        if height!=self.next_height:self.next_height=height;self.next_round=0
        initial=self.next_round;self.next_round+=max_rounds
        atomic_write(self.progress_path,{"height":height,"round":self.next_round})
        active=[];start=time.perf_counter();before=self.report()["peer_transport"]
        for group in self._group():
            addresses=[self.call(n,"address") for n in group]
            for n in group:
                if self.call(n,"status")["height"]!=height-1:continue
                self.call(n,"auto_start",height,initial,self.mempool[:MAX_TX],addresses,max_rounds,timeout_ms,self.malicious==n);active.append(n)
        if not active:raise ValueError("no validator can enter requested height")
        # Poll terminal status; don't send proposal, vote, precommit or commit commands.
        deadline=time.monotonic()+max_rounds*3*min(2.5,timeout_ms/1000*(1+.45*max_rounds))+8
        while time.monotonic()<deadline:
            observed=[self.call(n,"auto_status") for n in active]
            if all(not s["running"] for s in observed):break
            if any(s["committed"] for s in observed):
                # Give peers time to independently see the same certificate.
                time.sleep(min(.8,max(.25,timeout_ms/1000)))
                observed=[self.call(n,"auto_status") for n in active]
                break
            time.sleep(.035)
        observed=[self.call(n,"auto_stop") if self.call(n,"auto_status")["running"] else self.call(n,"auto_status") for n in active]
        for s in observed:
            for event in s["events"]:
                detail=event["detail"];kind=event["kind"];self.event(kind,detail,**{k:v for k,v in event.items() if k not in {"detail","kind"}})
        # Collect observed, independently authenticated messages for equivocation evidence.
        slots={}
        for n in active:
            for r in range(initial,max(initial,max(p["round"] for p in observed))+1):
                for msg in self.call(n,"inbox",height,r):
                    phase=msg.get("phase","proposal")
                    value=msg.get("value") if phase!="proposal" else msg["block"]["hash"]
                    slot=(msg["node"],r,phase);previous=slots.get(slot)
                    if previous and previous[0]!=value:
                        a,b=previous[1],msg
                        if not any(e.get("a")==a and e.get("b")==b for e in self.evidence):
                            self.evidence.append({"type":"proposal_equivocation" if phase=="proposal" else "vote_equivocation","a":a,"b":b,"height":height,"round":r})
                            self.event("evidence",f"Observed conflicting signed {phase} messages from {msg['node']}",height=height,round=r)
                    else:slots[slot]=(value,msg)
        self.evidence=self.evidence[-100:]
        best=self.best();committed=best["height"]==height;tx_count=0
        if committed:
            row=self.call(best["node"],"blocks",height)[0];txs=row["block"]["transactions"];tx_count=len(txs)
            identifiers={txid(t) for t in txs};self.mempool=[t for t in self.mempool if txid(t) not in identifiers]
            atomic_write(self.pool_path,self.mempool)
            self.next_height=height+1;self.next_round=0;atomic_write(self.progress_path,{"height":self.next_height,"round":0})
            if not self.partition:self.sync()
        counters=self.report()["peer_transport"];transmitted=sum(max(0,c["sent_bytes"]-before.get(n,{}).get("sent_bytes",0)) for n,c in counters.items())
        self.bytes+=transmitted
        measured={"height":height,"round":max(s["round"] for s in observed),"leader":leader(self.public,height,initial),"committed":committed,"hash":best["hash"] if committed else None,"transactions":tx_count,"duration_ms":round((time.perf_counter()-start)*1000,3),"message_bytes":transmitted,"mode":"autonomous"}
        self.metrics.append(measured);self.metrics=self.metrics[-1000:]
        return {**measured,"validators":observed}
    def finalize(self,max_rounds=8):
        if type(max_rounds) is not int or not 1<=max_rounds<=16:raise ValueError("invalid round limit")
        rounds=[]
        for _ in range(max_rounds):
            r=self.round();rounds.append(r)
            if r["committed"]:break
        return {"committed":rounds[-1]["committed"],"rounds":rounds}
    def proof(self,kind,ident):
        history=self.history()
        if kind=="state":
            snap=self.call(self.best()["node"],"certified_snapshot");proof=state_proof(snap["state"],ident)
            return dict(proof=proof,kind=kind,header=snap["header"],hash=snap["hash"],certificate=snap["certificate"],round=snap["round"],validators=self.public)
        if not history:raise ValueError("finalize a block first")
        if kind=="transaction":
            for row in history:
                for i,tx in enumerate(row["block"]["transactions"]):
                    if txid(tx)==ident:
                        return dict(proof=merkle_proof(row["block"]["transactions"],i),kind=kind,header=row["block"]["header"],hash=row["block"]["hash"],certificate=row["certificate"],round=row["round"],validators=self.public)
        raise ValueError("proof target missing")
    def report(self):
        successful=[m for m in self.metrics if m["committed"]]
        durations=sorted(m["duration_ms"] for m in successful)
        def percentile(p):return durations[max(0,min(len(durations)-1,__import__("math").ceil(len(durations)*p)-1))] if durations else None
        total=sum(m["duration_ms"] for m in self.metrics)
        n=sum(m["transactions"] for m in successful)
        storage=sum(p.stat().st_size for p in self.root.glob("*.db*"))
        return {"rounds":len(self.metrics),"commits":len(successful),"transactions":n,"p50_ms":percentile(.5),"p95_ms":percentile(.95),"tx_per_second":round(n/(total/1000),2) if total else None,"routed_payload_bytes":sum(m["message_bytes"] for m in self.metrics),"sqlite_bytes":storage,"peer_transport":{n:self.call(n,"stats") for n in self.nodes if n not in self.offline} if self.processes else {},"samples":self.metrics[-120:],"scope":"Measured isolated lab process runs, not a production network or raw network bandwidth"}
    def propose_membership(self,replace,candidate):
        if len(self.governance)>=64:raise ValueError("proposal limit reached")
        secret,public=keypair();p=membership_proposal(self.chain,self.public,replace,candidate,public);self.candidate_keys[p["id"]]=secret;atomic_write(self.candidate_path,self.candidate_keys);self.governance.append(p);atomic_write(self.governance_path,self.governance);return p
    def approve_membership(self,ident,node):
        if node not in self.nodes or node in self.offline:raise ValueError("validator unavailable")
        p=next((p for p in self.governance if p["id"]==ident),None)
        if p is None:raise ValueError("unknown proposal")
        if any(a["node"]==node for a in p["approvals"]):raise ValueError("validator already approved")
        p["approvals"].append(self.call(node,"approve_membership",p));atomic_write(self.governance_path,self.governance);return p
    def activate_membership(self,ident):
        if len(self.epoch_paths)>=16:raise ValueError("educational epoch limit reached")
        if self.partition or self.offline or self.malicious or self.mempool or self.impairment["drop_pct"] or self.impairment["delay_ms"]:raise ValueError("heal all faults and finalize pending transactions before reconfiguration")
        p=next((p for p in self.governance if p["id"]==ident),None)
        if p is None or not verify_approvals(p,self.public,self.chain):raise ValueError("quorum-approved proposal required")
        secret=self.candidate_keys.get(ident)
        if not secret or pubkey(secret)!=p["candidate_public"]:raise ValueError("candidate key unavailable; create a fresh proposal")
        self.sync();snapshot=self.call(self.best()["node"],"certified_snapshot");body=transition_body(p,self.public,snapshot)
        for n in self.nodes:
            status=self.call(n,"epoch_status")
            if status["height"]!=snapshot["header"]["height"] or status["hash"]!=snapshot["hash"] or status["pending_votes"] or (status["transition"] and status["transition"]["body"]!=body):raise ValueError("all nodes must be at the same clean certified boundary; finish the current height first")
        votes=[self.call(n,"sign_epoch",p,snapshot,body) for n in sorted(self.nodes)]
        record={"proposal":p,"snapshot":snapshot,"body":body,"votes":votes,"next_chain":next_chain(body)}
        if not verify_transition(record,self.public,self.chain):raise ValueError("epoch transition failed verification")
        name="epoch-"+digest(body);path=self.base/"epochs"/name;path.mkdir(parents=True,exist_ok=True)
        config={"chain":record["next_chain"],"wallets":self.cfg["wallets"],"validators":{n:k for n,k in self.cfg["validators"].items() if n!=p["replace"]},"initial_state":snapshot["state"]}
        config["validators"][p["candidate"]]={"secret":secret,"public":p["candidate_public"]}
        for f,v in ((path/"network.json",config),(path/"transition.json",record)):
            if f.exists() and json.loads(f.read_text())!=v:raise ValueError("existing epoch does not match certified transition")
            if not f.exists():atomic_write(f,v)
        new_lab=Lab(path,processes=self.processes);new_lab.base=self.base;new_lab.epoch_paths=self.epoch_paths+[name]
        try:
            if new_lab.best()["state_root"]!=snapshot["header"]["state_root"] or set(new_lab.public)!=set(body["new_validators"]):raise ValueError("initialized epoch does not match checkpoint")
            atomic_write(self.base/"active_epoch.json",{"epochs":new_lab.epoch_paths})
        except Exception:
            new_lab.close();raise
        self.close();new_lab.event("epoch",f"Certified new epoch activated; {p['candidate']} replaces {p['replace']}",epoch=len(new_lab.epoch_paths))
        return new_lab
    def epoch_history(self):
        return [json.loads((self.base/"epochs"/n/"transition.json").read_text()) for n in self.epoch_paths]
    def status(self):
        statuses=self.statuses();tip=self.best()
        return {"chain":self.chain,"epoch":len(self.epoch_paths),"epoch_history":self.epoch_history(),"validators":statuses,"public_keys":self.public,"quorum":quorum(self.public),"height":tip["height"],"block_hash":tip["hash"],"state_root":tip["state_root"],"next_round":self.next_round,"leader":leader(self.public,tip["height"]+1,self.next_round),"partition":self.partition,"malicious":self.malicious,"impairment":self.impairment,"mempool":self.mempool,"state":self.state(),"history":self.history()[-100:],"transactions":[{"height":r["block"]["header"]["height"],"id":txid(t),"transaction":t} for r in self.history()[-100:] for t in r["block"]["transactions"]],"events":self.trace[-200:],"evidence":self.evidence[-30:],"metrics":self.report(),"governance":[dict(p,approved=verify_approvals(p,self.public,self.chain),activated=False) for p in self.governance]}
