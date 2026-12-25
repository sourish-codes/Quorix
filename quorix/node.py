"""Independent validator state, persisted signed votes and locking rules.

Round scheduling and delivery are controlled by the lab harness. Not a
production peer-to-peer consensus implementation or a formal safety proof.
"""
import sqlite3,json
from pathlib import Path
from .crypto import canonical,digest,sign
from .ledger import genesis,state_root,build_block,validate_block
from .protocol import leader,make_vote,make_proposal,validate_proposal,check_certificate

class Validator:
    def __init__(self,path,node,secret,validators,wallets,chain,initial_state=None):
        self.node=node;self.secret=secret;self.validators=validators;self.chain=chain
        self.initial=initial_state if initial_state is not None else genesis(wallets)
        self.db=sqlite3.connect(str(path),isolation_level=None,check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("CREATE TABLE IF NOT EXISTS blocks(height INTEGER PRIMARY KEY,body TEXT NOT NULL,certificate TEXT NOT NULL,round INTEGER NOT NULL,state TEXT NOT NULL);CREATE TABLE IF NOT EXISTS votes(height INTEGER,round INTEGER,phase TEXT,body TEXT NOT NULL,PRIMARY KEY(height,round,phase));CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);")
        expected={"chain":chain,"node":node,"validators":validators,"genesis":self.initial}
        old=self._get("identity")
        if old is None:self._set("identity",expected)
        elif old!=expected:raise ValueError("validator database belongs to a different network")
    def close(self):self.db.close()
    def _get(self,k,default=None):
        r=self.db.execute("SELECT value FROM meta WHERE key=?",(k,)).fetchone()
        return json.loads(r[0]) if r else default
    def _set(self,k,v):
        self.db.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,canonical(v).decode()))
    def tip(self):
        r=self.db.execute("SELECT height,body,state FROM blocks ORDER BY height DESC LIMIT 1").fetchone()
        checkpoint=self._get("checkpoint")
        if checkpoint and (not r or checkpoint["header"]["height"]>r[0]):return checkpoint["header"]["height"],checkpoint["hash"],checkpoint["state"]
        return (r[0],json.loads(r[1])["hash"],json.loads(r[2])) if r else (0,digest({"chain":self.chain,"genesis":self.initial,"validators":self.validators}),self.initial)
    def status(self):
        h,parent,state=self.tip();lock=self._get("lock");valid=self._get("valid")
        return {"node":self.node,"height":h,"hash":parent,"state_root":state_root(state),"lock_round":lock["round"] if lock and lock["height"]==h+1 else -1,"valid_round":valid["round"] if valid and valid["height"]==h+1 else -1,"checkpoint_height":self._get("checkpoint",{}).get("header",{}).get("height",0) if self._get("checkpoint") else 0}
    def state(self):return self.tip()[2]
    def blocks(self,start=1):
        return [{"block":json.loads(body),"certificate":json.loads(cert),"round":r} for body,cert,r in self.db.execute("SELECT body,certificate,round FROM blocks WHERE height>=? ORDER BY height",(start,))]
    def certified_snapshot(self):
        h,_,state=self.tip()
        if h==0:raise ValueError("no certified blocks")
        r=self.db.execute("SELECT body,certificate,round FROM blocks WHERE height=?",(h,)).fetchone()
        if not r:return self._get("checkpoint")
        b=json.loads(r[0]);return {"header":b["header"],"hash":b["hash"],"certificate":json.loads(r[1]),"round":r[2],"state":state}
    def install_snapshot(self,snapshot):
        from .snapshot import verify_snapshot
        if not verify_snapshot(snapshot,self.validators,self.chain):raise ValueError("invalid certified snapshot")
        h,tip,_=self.tip();target=snapshot["header"]["height"]
        if target<h or (target==h and tip!=snapshot["hash"]):raise ValueError("snapshot rollback or conflicting tip")
        if target==h:return self.status()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._set("checkpoint",snapshot);self._set("lock",None);self._set("valid",None);self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK");raise
        return self.status()
    def proposal(self,round_no,transactions,alternate=False):
        if self._get("epoch_transition"):raise ValueError("old epoch frozen by signed transition")
        h,parent,state=self.tip();h+=1
        if self.node!=leader(self.validators,h,round_no):raise ValueError("not current proposer")
        valid=self._get("valid")
        if valid and valid["height"]==h and valid["round"]<round_no and not alternate:
            return make_proposal(self.secret,self.node,self.chain,h,round_no,valid["block"],valid["round"],valid["proof"])
        if alternate: transactions=[]
        block=build_block(self.chain,h,parent,state,transactions)
        return make_proposal(self.secret,self.node,self.chain,h,round_no,block)
    def _enter_round(self,height,round_no):
        current=self._get("round",{"height":height,"round":-1})
        if current["height"]==height and round_no<current["round"]:raise ValueError("stale round")
        if current["height"]!=height or round_no>current["round"]:self._set("round",{"height":height,"round":round_no})
    def _vote(self,height,round_no,phase,value):
        if self._get("epoch_transition"):raise ValueError("old epoch frozen by signed transition")
        previous=self.db.execute("SELECT body FROM votes WHERE height=? AND round=? AND phase=?",(height,round_no,phase)).fetchone()
        if previous:
            # Persist and return exactly the same signed vote; never re-sign a conflict.
            return json.loads(previous[0])
        self._enter_round(height,round_no)
        v=make_vote(self.secret,self.node,self.chain,height,round_no,phase,value)
        self.db.execute("INSERT INTO votes VALUES(?,?,?,?)",(height,round_no,phase,canonical(v).decode()))
        return v
    def prevote(self,round_no,proposal):
        h,parent,state=self.tip();h+=1;value=None
        lock=self._get("lock")
        if proposal and validate_proposal(proposal,self.validators,self.chain,h,round_no):
            try:
                b=proposal["block"]
                validate_block(b,self.chain,h,parent,state)
                if not lock or lock["height"]!=h or lock["block"]==b["hash"] or proposal["valid_round"]>=lock["round"]:
                    value=b["hash"]
            except (ValueError,TypeError,KeyError):pass
        return self._vote(h,round_no,"prevote",value)
    def precommit(self,round_no,block,votes):
        if self._get("epoch_transition"):raise ValueError("old epoch frozen by signed transition")
        h,parent,state=self.tip();h+=1;value=None
        lock=self._get("lock")
        previous=self.db.execute("SELECT body FROM votes WHERE height=? AND round=? AND phase='precommit'",(h,round_no)).fetchone()
        if previous:return json.loads(previous[0])
        self._enter_round(h,round_no)
        # A validator may not lock backwards in a stale round.
        if block and (not lock or lock["height"]!=h or lock["round"]<=round_no):
            try:
                validate_block(block,self.chain,h,parent,state)
                if check_certificate(votes,self.validators,self.chain,h,round_no,"prevote",block["hash"]):value=block["hash"]
            except (ValueError,TypeError,KeyError):pass
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if value is not None:
                self._set("lock",{"height":h,"round":round_no,"block":value})
                self._set("valid",{"height":h,"round":round_no,"block":block,"proof":votes})
            vote=self._vote(h,round_no,"precommit",value)
            self.db.execute("COMMIT")
            return vote
        except Exception:
            self.db.execute("ROLLBACK");raise
    def commit(self,block,round_no,certificate):
        h,parent,state=self.tip();height=block["header"]["height"]
        if height<=h:
            r=self.db.execute("SELECT body FROM blocks WHERE height=?",(height,)).fetchone()
            checkpoint=self._get("checkpoint")
            if not r:
                if checkpoint and height==checkpoint["header"]["height"] and block["hash"]==checkpoint["hash"]:return self.status()
                raise ValueError("historical block unavailable at checkpoint")
            if json.loads(r[0])!=block:raise ValueError("conflicting finalized block")
            return self.status()
        if self._get("epoch_transition"):raise ValueError("old epoch frozen by signed transition")
        next_state=validate_block(block,self.chain,h+1,parent,state)
        if not check_certificate(certificate,self.validators,self.chain,h+1,round_no,"precommit",block["hash"]):raise ValueError("invalid commit certificate")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO blocks VALUES(?,?,?,?,?)",(h+1,canonical(block).decode(),canonical(certificate).decode(),round_no,canonical(next_state).decode()))
            self._set("lock",None);self._set("valid",None);self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK");raise
        return self.status()
    def epoch_status(self):
        height,tip,_=self.tip()
        pending=bool(self.db.execute("SELECT 1 FROM votes WHERE height>? LIMIT 1",(height,)).fetchone())
        return {"height":height,"hash":tip,"pending_votes":pending,"transition":self._get("epoch_transition")}
    def sign_epoch(self,proposal,snapshot,body):
        from .epoch import transition_body
        from .governance import verify_approvals
        from .snapshot import verify_snapshot
        previous=self._get("epoch_transition")
        if previous:
            if previous["body"]!=body:raise ValueError("validator already signed a different epoch transition")
            return previous["vote"]
        status=self.epoch_status()
        if status["pending_votes"] or status["hash"]!=snapshot["hash"] or status["height"]!=snapshot["header"]["height"]:raise ValueError("validator is not at a quiet certified boundary")
        if not verify_snapshot(snapshot,self.validators,self.chain) or not verify_approvals(proposal,self.validators,self.chain) or body!=transition_body(proposal,self.validators,snapshot):raise ValueError("invalid transition")
        vote={"node":self.node,"sig":sign(self.secret,"quorix/epoch/v1",body)}
        # Durable freeze before releasing signature prevents honest extension of old epoch.
        self._set("epoch_transition",{"body":body,"vote":vote})
        return vote
    def approve_membership(self,proposal):
        body={k:proposal[k] for k in ("chain","replace","candidate","candidate_public","current_set")}
        if body["chain"]!=self.chain or body["current_set"]!=digest(self.validators) or body["replace"] not in self.validators or body["candidate"] in self.validators or digest(body)!=proposal["id"]:raise ValueError("invalid governance proposal")
        return {"node":self.node,"sig":sign(self.secret,"quorix/governance/v1",proposal["id"])}
    def equivocate(self,height,round_no,phase,value):
        # Explicit fault-injection endpoint used only by the isolated laboratory harness.
        return make_vote(self.secret,self.node,self.chain,height,round_no,phase,value)
