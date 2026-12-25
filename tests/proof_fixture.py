"""Emit a real certified proof for cross-language verification, no private keys."""
import json,tempfile
from quorix.lab import Lab
from quorix.ledger import txid
def main():
    with tempfile.TemporaryDirectory() as d,Lab(d,processes=False) as lab:
        tx=lab.submit("alice","transfer",{"to":"bob","amount":4});lab.finalize()
        print(json.dumps({"chain":lab.chain,"validators":lab.public,"bundle":lab.proof("transaction",txid(tx)),"state":lab.proof("state","accounts/bob")}))
if __name__=="__main__":main()
