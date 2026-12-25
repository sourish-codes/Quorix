import copy,tempfile,unittest
from pathlib import Path
from quorix.crypto import keypair,sign,verify,merkle_root,merkle_proof,verify_merkle,digest
from quorix.ledger import genesis,make_tx,apply_tx,state_root,build_block,validate_block,txid
from quorix.protocol import make_vote,check_certificate,leader
from quorix.lab import Lab
from quorix.lightclient import verify_proof

class CryptoTests(unittest.TestCase):
    def test_ed25519_domain_and_mutation(self):
        s,p=keypair();message={"a":1};sig=sign(s,"one",message)
        self.assertTrue(verify(p,"one",message,sig))
        self.assertFalse(verify(p,"two",message,sig))
        self.assertFalse(verify(p,"one",{"a":2},sig))
    def test_merkle_odd_even_and_tampering(self):
        for n in range(1,20):
            values=[{"i":i} for i in range(n)]
            for i in range(n):
                proof=merkle_proof(values,i);self.assertTrue(verify_merkle(proof,merkle_root(values)))
                proof["value"]={"i":-1};self.assertFalse(verify_merkle(proof,merkle_root(values)))
    def test_duplicate_and_mixed_votes_rejected(self):
        keys={f"V{i}":keypair() for i in range(1,5)}
        public={k:v[1] for k,v in keys.items()};v=[make_vote(keys[n][0],n,"c",1,0,"prevote","a"*64) for n in list(keys)[:3]]
        self.assertTrue(check_certificate(v,public,"c",1,0,"prevote","a"*64))
        self.assertFalse(check_certificate([v[0],v[0],v[1]],public,"c",1,0,"prevote","a"*64))
        self.assertFalse(check_certificate(v,public,"c",1,1,"prevote","a"*64))
        self.assertFalse(check_certificate(v,public,"c",1,0,"precommit","a"*64))

class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.a,self.ap=keypair();self.b,self.bp=keypair();self.state=genesis({"alice":self.ap,"bob":self.bp})
    def test_replay_and_signature(self):
        tx=make_tx(self.a,"c","alice",1,"transfer",{"to":"bob","amount":51});new=apply_tx(self.state,tx,"c")
        self.assertEqual(new["accounts"]["bob"]["balance"],10051)
        self.assertEqual(self.state["accounts"]["bob"]["balance"],10000)
        with self.assertRaises(ValueError):apply_tx(new,tx,"c")
        tx["args"]["amount"]=999
        with self.assertRaises(ValueError):apply_tx(self.state,tx,"c")
    def test_invalid_amount_and_cross_chain(self):
        for amount in [-1,0,True,10001]:
            with self.assertRaises(ValueError):apply_tx(self.state,make_tx(self.a,"c","alice",1,"transfer",{"to":"bob","amount":amount}),"c")
        with self.assertRaises(ValueError):apply_tx(self.state,make_tx(self.a,"other","alice",1,"transfer",{"to":"bob","amount":1}),"c")
    def test_assets_and_vm(self):
        s=apply_tx(self.state,make_tx(self.a,"c","alice",1,"create_asset",{"asset":"demo"}),"c")
        with self.assertRaises(ValueError):apply_tx(s,make_tx(self.b,"c","bob",1,"transfer_asset",{"asset":"demo","to":"alice"}),"c")
        s=apply_tx(s,make_tx(self.a,"c","alice",2,"transfer_asset",{"asset":"demo","to":"bob"}),"c")
        self.assertEqual(s["assets"]["demo"]["owner"],"bob")
        program=[["PUSH",2],["PUSH",7],["MUL"],["STORE","counter"]]
        s=apply_tx(s,make_tx(self.a,"c","alice",3,"execute",{"program":program}),"c")
        self.assertEqual(s["storage"]["alice:counter"],14)
        with self.assertRaises(ValueError):apply_tx(s,make_tx(self.a,"c","alice",4,"execute",{"program":[["MUL"]]}),"c")
    def test_header_commitment(self):
        tx=make_tx(self.a,"c","alice",1,"transfer",{"to":"bob","amount":5})
        b=build_block("c",1,"parent",self.state,[tx])
        self.assertEqual(state_root(validate_block(b,"c",1,"parent",self.state)),b["header"]["state_root"])
        b["header"]["count"]=9
        with self.assertRaises(ValueError):validate_block(b,"c",1,"parent",self.state)

class LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.lab=Lab(self.tmp.name,processes=False)
    def tearDown(self):self.lab.close();self.tmp.cleanup()
    def test_commit_and_proof(self):
        tx=self.lab.submit("alice","transfer",{"to":"bob","amount":25})
        result=self.lab.finalize();self.assertTrue(result["committed"])
        self.assertEqual({s["height"] for s in self.lab.statuses()},{1})
        self.assertEqual(len({s["hash"] for s in self.lab.statuses()}),1)
        proof=self.lab.proof("transaction",txid(tx))
        self.assertTrue(verify_proof(proof,self.lab.public,self.lab.chain))
        proof["proof"]["value"]["args"]["amount"]=99
        self.assertFalse(verify_proof(proof,self.lab.public,self.lab.chain))
        self.assertTrue(verify_proof(self.lab.proof("state","accounts/bob"),self.lab.public,self.lab.chain))
    def test_partition_safety_and_heal(self):
        self.lab.submit("alice","transfer",{"to":"bob","amount":3})
        self.lab.fault("partition");self.assertFalse(self.lab.finalize(3)["committed"])
        self.assertEqual(self.lab.best()["height"],0);self.lab.fault("heal")
        self.assertTrue(self.lab.finalize()["committed"])
        self.assertEqual(len({s["hash"] for s in self.lab.statuses()}),1)
    def test_offline_proposer_rotation_and_recovery(self):
        self.lab.submit("alice","transfer",{"to":"bob","amount":3})
        self.lab.fault("crash","V1");r=self.lab.finalize()
        self.assertTrue(r["committed"]);self.assertFalse(r["rounds"][0]["committed"])
        self.lab.fault("restart","V1");self.assertEqual({s["height"] for s in self.lab.statuses()},{1})
    def test_equivocation_evidence(self):
        self.lab.submit("alice","transfer",{"to":"bob","amount":3})
        self.lab.fault("equivocate","V1")
        self.assertFalse(self.lab.round()["committed"])
        self.assertTrue(any(e["type"]=="proposal_equivocation" for e in self.lab.evidence))
        self.lab.fault("clear_equivocation");self.assertTrue(self.lab.finalize()["committed"])
        self.assertEqual(len({s["hash"] for s in self.lab.statuses()}),1)
    def test_persistent_votes_and_locks(self):
        v=self.lab.call("V1","proposal",0,[])
        p=self.lab.call("V1","prevote",0,v)
        self.lab.fault("crash","V1");self.lab.fault("restart","V1")
        self.assertEqual(self.lab.call("V1","prevote",0,None),p)
    def test_restart_preserves_commits(self):
        self.lab.submit("alice","transfer",{"to":"bob","amount":55});self.lab.finalize()
        h=self.lab.best()["hash"];self.lab.close();self.lab=Lab(self.tmp.name,processes=False)
        self.assertEqual(self.lab.best()["hash"],h)
        self.assertEqual(self.lab.state()["accounts"]["bob"]["balance"],10055)
    def test_random_fault_schedules(self):
        import random
        rng=random.Random(102)
        for i in range(12):
            self.lab.submit("alice","transfer",{"to":"bob","amount":1})
            fault=rng.choice(["partition","crash","equivocate","none"])
            if fault!="none":
                self.lab.fault(fault,rng.choice(list(self.lab.nodes)) if fault!="partition" else None)
                self.lab.finalize(2);self.lab.fault("heal")
            self.assertTrue(self.lab.finalize()["committed"])
            self.assertEqual(len({s["hash"] for s in self.lab.statuses()}),1)

class ProcessTests(unittest.TestCase):
    def test_real_processes(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            self.assertEqual(len({v.process.pid for v in lab.nodes.values()}),4)
            lab.submit("alice","transfer",{"to":"bob","amount":6})
            lab.fault("crash","V1");self.assertTrue(lab.finalize()["committed"])
            lab.fault("restart","V1");self.assertEqual({s["height"] for s in lab.statuses()},{1})
            self.assertEqual(lab.state()["accounts"]["bob"]["balance"],10006)

if __name__=="__main__":unittest.main()
