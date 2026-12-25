"""Deterministic state machine, synthetic asset contracts and verifiable state."""
from copy import deepcopy
import re
from .crypto import digest, sign, verify, merkle_root, merkle_proof

MAX_AMOUNT=10**12
MAX_TX=64
NAME=re.compile(r"[A-Za-z0-9_-]{1,48}\Z")
TX_KEYS={"chain","sender","nonce","kind","args","sig"}

def valid_name(s):
    return isinstance(s,str) and NAME.fullmatch(s) is not None

def integer(n,lo,hi):
    return type(n) is int and lo<=n<=hi

def genesis(wallets):
    return {"accounts":{name:{"balance":10000,"nonce":0,"pub":pub} for name,pub in sorted(wallets.items())},"assets":{},"storage":{}}

def state_records(state):
    return [{"key":f"{kind}/{k}","value":v} for kind in ("accounts","assets","storage") for k,v in sorted(state[kind].items())]

def state_root(state):
    return merkle_root(state_records(state))

def state_proof(state,key):
    values=state_records(state)
    for i,r in enumerate(values):
        if r["key"]==key: return merkle_proof(values,i)
    raise ValueError("record not found; non-inclusion proofs are not implemented")

def make_tx(secret,chain,sender,nonce,kind,args):
    body={"chain":chain,"sender":sender,"nonce":nonce,"kind":kind,"args":args}
    return {**body,"sig":sign(secret,"quorix/transaction/v1",body)}

def txid(tx):
    return digest(tx)

def apply_tx(state,tx,chain):
    """Validate before mutating; raise on any failure. State input is never mutated."""
    if not isinstance(tx,dict) or set(tx)!=TX_KEYS or tx["chain"]!=chain or not valid_name(tx["sender"]):
        raise ValueError("invalid transaction shape or chain")
    sender=tx["sender"]; account=state["accounts"].get(sender)
    if not account or not integer(tx["nonce"],1,MAX_AMOUNT) or tx["nonce"]!=account["nonce"]+1:
        raise ValueError("unknown sender or invalid nonce")
    body={k:v for k,v in tx.items() if k!="sig"}
    if not verify(account["pub"],"quorix/transaction/v1",body,tx["sig"]):
        raise ValueError("invalid transaction signature")
    args=tx["args"];kind=tx["kind"]
    if not isinstance(args,dict): raise ValueError("arguments must be an object")
    s=deepcopy(state); accounts=s["accounts"]; a=accounts[sender]
    if kind=="transfer":
        if set(args)!={"to","amount"} or not valid_name(args["to"]) or args["to"] not in accounts or args["to"]==sender: raise ValueError("invalid recipient")
        amount=args["amount"]
        if not integer(amount,1,MAX_AMOUNT) or a["balance"]<amount: raise ValueError("invalid amount or insufficient synthetic balance")
        a["balance"]-=amount;accounts[args["to"]]["balance"]+=amount
    elif kind=="create_asset":
        if set(args)!={"asset"} or not valid_name(args["asset"]) or args["asset"] in s["assets"]: raise ValueError("invalid or duplicate asset")
        if sender!="alice": raise ValueError("only synthetic issuer Alice may create assets")
        s["assets"][args["asset"]]={"owner":sender,"issuer":sender}
    elif kind=="transfer_asset":
        if set(args)!={"asset","to"} or not valid_name(args["asset"]) or not valid_name(args["to"]) or args["to"] not in accounts: raise ValueError("invalid asset transfer")
        asset=s["assets"].get(args["asset"])
        if not asset or asset["owner"]!=sender: raise ValueError("asset ownership required")
        asset["owner"]=args["to"]
    elif kind=="execute":
        # Bounded deterministic stack VM. Namespaces are sender-owned; no network, filesystem, clock or eval.
        if set(args)!={"program"} or not isinstance(args["program"],list) or not 1<=len(args["program"])<=64: raise ValueError("invalid bounded program")
        stack=[]
        for ins in args["program"]:
            if not isinstance(ins,list) or not ins or not isinstance(ins[0],str): raise ValueError("invalid instruction")
            op=ins[0]
            if op=="PUSH" and len(ins)==2 and integer(ins[1],-MAX_AMOUNT,MAX_AMOUNT):
                stack.append(ins[1])
            elif op=="LOAD" and len(ins)==2 and valid_name(ins[1]):
                stack.append(s["storage"].get(f"{sender}:{ins[1]}",0))
            elif op in {"ADD","SUB","MUL"} and len(ins)==1 and len(stack)>=2:
                rhs=stack.pop();lhs=stack.pop()
                val=lhs+rhs if op=="ADD" else lhs-rhs if op=="SUB" else lhs*rhs
                if not integer(val,-MAX_AMOUNT,MAX_AMOUNT): raise ValueError("VM arithmetic bound exceeded")
                stack.append(val)
            elif op=="STORE" and len(ins)==2 and valid_name(ins[1]) and stack:
                s["storage"][f"{sender}:{ins[1]}"]=stack.pop()
            else: raise ValueError("invalid instruction or stack underflow")
            if len(stack)>32: raise ValueError("VM stack limit")
    else: raise ValueError("unsupported transaction kind")
    a["nonce"]+=1
    return s

def apply_batch(state,transactions,chain):
    if not isinstance(transactions,list) or len(transactions)>MAX_TX: raise ValueError("block transaction limit")
    seen=set()
    for tx in transactions:
        ident=txid(tx)
        if ident in seen: raise ValueError("duplicate transaction")
        seen.add(ident)
        state=apply_tx(state,tx,chain)
    return state

def build_block(chain,height,parent,state,transactions):
    if not integer(height,1,MAX_AMOUNT):raise ValueError("invalid height")
    next_state=apply_batch(state,transactions,chain)
    header={"chain":chain,"height":height,"parent":parent,"tx_root":merkle_root(transactions),"state_root":state_root(next_state),"count":len(transactions)}
    return {"header":header,"transactions":deepcopy(transactions),"hash":digest(header)}

def validate_block(block,chain,height,parent,state):
    if not isinstance(block,dict) or set(block)!={"header","transactions","hash"}: raise ValueError("invalid block shape")
    expected=build_block(chain,height,parent,state,block["transactions"])
    if block!=expected: raise ValueError("block hash, parent or state commitment mismatch")
    return apply_batch(state,block["transactions"],chain)
