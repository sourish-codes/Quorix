"""Certified epoch migration with an explicitly trusted prior committee.

A new epoch has a new chain domain and height starts at zero. The old epoch is
frozen at its certified checkpoint once validators sign the transition.
Historical databases stay intact. This is a controlled laboratory reconfiguration,
not an uninterrupted production membership-change protocol.
"""
from .crypto import digest,verify,pubkey
from .governance import verify_approvals
from .snapshot import verify_snapshot
from .protocol import quorum

def transition_body(proposal,validators,snapshot):
    new_set=dict(validators);del new_set[proposal["replace"]];new_set[proposal["candidate"]]=proposal["candidate_public"]
    return {"old_chain":proposal["chain"],"old_set":digest(validators),"new_validators":new_set,"checkpoint_hash":snapshot["hash"],"checkpoint_height":snapshot["header"]["height"],"state_root":snapshot["header"]["state_root"],"proposal_id":proposal["id"]}

def next_chain(body):return "quorix-epoch-"+digest(body)

def verify_transition(record,trusted,chain):
    try:
        proposal=record["proposal"];snapshot=record["snapshot"];body=record["body"];votes=record["votes"]
        if body!=transition_body(proposal,trusted,snapshot) or body["old_chain"]!=chain or record["next_chain"]!=next_chain(body):return False
        if not verify_snapshot(snapshot,trusted,chain) or not verify_approvals(proposal,trusted,chain):return False
        if len(body["new_validators"])!=len(trusted) or len(set(body["new_validators"].values()))!=len(trusted):return False
        if len(votes)<quorum(trusted) or len(votes)>len(trusted) or len({v["node"] for v in votes})!=len(votes):return False
        return all(v["node"] in trusted and verify(trusted[v["node"]],"quorix/epoch/v1",body,v["sig"]) for v in votes)
    except (KeyError,TypeError,ValueError):return False
