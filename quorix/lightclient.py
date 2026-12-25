"""Independent proof checking against an explicitly trusted validator set."""
from .crypto import digest,verify_merkle
from .protocol import check_certificate

def verify_proof(bundle,trusted_validators,trusted_chain):
    try:
        header=bundle["header"]
        if header["chain"]!=trusted_chain or digest(header)!=bundle["hash"]:return False
        if bundle["kind"]=="transaction":root=header["tx_root"]
        elif bundle["kind"]=="state":root=header["state_root"]
        else:return False
        return check_certificate(bundle["certificate"],trusted_validators,trusted_chain,header["height"],bundle["round"],"precommit",bundle["hash"]) and verify_merkle(bundle["proof"],root)
    except (TypeError,KeyError,ValueError):return False
