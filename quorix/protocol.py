"""Signed messages and quorum verification for a four-validator educational BFT lab."""
from .crypto import sign,verify
from .ledger import integer,MAX_AMOUNT

def quorum(validators):
    return len(validators)*2//3+1

def leader(validators,height,round_no):
    ids=sorted(validators)
    return ids[(height-1+round_no)%len(ids)]

def make_vote(secret,node,chain,height,round_no,phase,value):
    body={"node":node,"chain":chain,"height":height,"round":round_no,"phase":phase,"value":value}
    return {**body,"sig":sign(secret,"quorix/vote/v1",body)}

def hash_value(value):
    return value is None or isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def valid_vote(v,validators,chain,height,round_no,phase,value):
    try:
        if set(v)!={"node","chain","height","round","phase","value","sig"} or v["node"] not in validators or v["chain"]!=chain or type(v["height"]) is not int or type(v["round"]) is not int or v["height"]!=height or v["round"]!=round_no or v["phase"]!=phase or v["value"]!=value or not hash_value(value):return False
        return verify(validators[v["node"]],"quorix/vote/v1",{k:value for k,value in v.items() if k!="sig"},v["sig"])
    except (KeyError,TypeError,ValueError):return False

def check_certificate(votes,validators,chain,height,round_no,phase,value):
    if not isinstance(votes,list) or len(votes)<quorum(validators) or len(votes)>len(validators) or phase not in {"prevote","precommit"} or not integer(height,1,MAX_AMOUNT) or not integer(round_no,0,MAX_AMOUNT):return False
    try:
        return len({v["node"] for v in votes})==len(votes) and all(valid_vote(v,validators,chain,height,round_no,phase,value) for v in votes)
    except (KeyError,TypeError):return False

def make_proposal(secret,node,chain,height,round_no,block,valid_round=-1,proof=None):
    body={"node":node,"chain":chain,"height":height,"round":round_no,"block":block,"valid_round":valid_round,"proof":proof or []}
    return {**body,"sig":sign(secret,"quorix/proposal/v1",body)}

def validate_proposal(p,validators,chain,height,round_no):
    try:
        if set(p)!={"node","chain","height","round","block","valid_round","proof","sig"} or p["node"]!=leader(validators,height,round_no) or p["chain"]!=chain or type(p["height"]) is not int or type(p["round"]) is not int or p["height"]!=height or p["round"]!=round_no: return False
        if not verify(validators[p["node"]],"quorix/proposal/v1",{k:v for k,v in p.items() if k!="sig"},p["sig"]):return False
        vr=p["valid_round"];value=p["block"]["hash"]
        if type(vr) is not int or not -1<=vr<round_no or not hash_value(value) or value is None:return False
        return (p["proof"]==[]) if vr==-1 else check_certificate(p["proof"],validators,chain,height,vr,"prevote",value)
    except (KeyError,TypeError,ValueError):return False
