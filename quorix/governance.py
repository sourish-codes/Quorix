"""Quorum-signed validator membership proposals; activation is deliberately separate.

Approvals are bound to the proposal, trusted chain and current validator keys.
We DO NOT change the live validator set in this version; that requires a
separately certified epoch-transition protocol and light-client trust updates.
"""
from .crypto import digest,verify,keypair
from .ledger import valid_name
from .protocol import quorum
def proposal(chain,validators,replace,candidate,candidate_public=None):
    if replace not in validators or not valid_name(candidate) or candidate in validators:raise ValueError("invalid membership candidate")
    pub=candidate_public or keypair()[1]
    if not isinstance(pub,str) or len(pub)!=64 or any(c not in "0123456789abcdef" for c in pub) or pub in validators.values():raise ValueError("invalid candidate key")
    body={"chain":chain,"replace":replace,"candidate":candidate,"candidate_public":pub,"current_set":digest(validators)}
    return {**body,"id":digest(body),"approvals":[]}
def verify_approvals(p,validators,chain):
    try:
        body={k:p[k] for k in ("chain","replace","candidate","candidate_public","current_set")}
        if body["chain"]!=chain or body["current_set"]!=digest(validators) or p["id"]!=digest(body) or body["replace"] not in validators or body["candidate"] in validators:return False
        approvals=p["approvals"]
        return len({v["node"] for v in approvals})==len(approvals) and len(approvals)>=quorum(validators) and all(v["node"] in validators and verify(validators[v["node"]],"quorix/governance/v1",p["id"],v["sig"]) for v in approvals)
    except (KeyError,TypeError,ValueError):return False
