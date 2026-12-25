"""Canonical JSON, domain-separated SHA-256 and standard Ed25519 signatures."""
import hashlib
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption
from cryptography.exceptions import InvalidSignature

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def keypair():
    private = Ed25519PrivateKey.generate()
    return private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(), private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

def pubkey(secret):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret)).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

def sign(secret, domain, body):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret)).sign(canonical([domain, body])).hex()

def verify(public, domain, body, signature):
    try:
        if not isinstance(signature, str) or len(signature) != 128 or len(public) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(bytes.fromhex(signature), canonical([domain, body]))
        return True
    except (InvalidSignature, ValueError, TypeError, OverflowError, AttributeError):
        return False

def leaf_hash(value):
    return hashlib.sha256(b"\x00"+canonical(value)).digest()

def branch_hash(left, right):
    return hashlib.sha256(b"\x01"+left+right).digest()

def merkle_root(values):
    nodes = [leaf_hash(v) for v in values]
    if not nodes:
        return hashlib.sha256(b"\x02").hexdigest()
    while len(nodes)>1:
        nodes = [branch_hash(nodes[i], nodes[i+1] if i+1<len(nodes) else nodes[i]) for i in range(0,len(nodes),2)]
    return nodes[0].hex()

def merkle_proof(values, index):
    if type(index) is not int or not 0<=index<len(values):
        raise ValueError("proof index out of range")
    nodes=[leaf_hash(v) for v in values]; path=[]; i=index
    while len(nodes)>1:
        sibling=i^1
        path.append({"side":"left" if i%2 else "right","hash":nodes[sibling if sibling<len(nodes) else i].hex()})
        nodes=[branch_hash(nodes[j],nodes[j+1] if j+1<len(nodes) else nodes[j]) for j in range(0,len(nodes),2)]
        i//=2
    return {"index":index,"count":len(values),"value":values[index],"path":path,"root":nodes[0].hex()}

def verify_merkle(proof, expected_root):
    try:
        n,i=proof["count"],proof["index"]
        if type(n) is not int or type(i) is not int or not 0<=i<n or n>1_000_000 or len(proof["path"])>20: return False
        h=leaf_hash(proof["value"]); path=iter(proof["path"])
        while n>1:
            p=next(path)
            side="left" if i%2 else "right"
            if p["side"]!=side or not isinstance(p["hash"],str) or len(p["hash"])!=64: return False
            sibling=bytes.fromhex(p["hash"])
            if i%2==0 and i+1==n and sibling!=h: return False
            h=branch_hash(sibling,h) if side=="left" else branch_hash(h,sibling)
            i//=2;n=(n+1)//2
        return next(path,None) is None and h.hex()==expected_root
    except (KeyError,TypeError,ValueError,AttributeError,StopIteration,OverflowError): return False
