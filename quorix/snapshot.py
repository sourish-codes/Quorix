"""Certified state snapshot export and local independent verification."""
from .crypto import digest
from .ledger import state_root
from .protocol import check_certificate

def export_snapshot(lab):
    return lab.call(lab.best()["node"],"certified_snapshot")
def verify_snapshot(snapshot,validators,chain):
    try:
        h=snapshot["header"]
        return h["chain"]==chain and snapshot["hash"]==digest(h) and h["state_root"]==state_root(snapshot["state"]) and check_certificate(snapshot["certificate"],validators,chain,h["height"],snapshot["round"],"precommit",snapshot["hash"])
    except (TypeError,KeyError,ValueError):return False
