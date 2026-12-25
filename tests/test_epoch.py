import tempfile,unittest,copy
from quorix.lab import Lab
from quorix.epoch import verify_transition
from quorix.lightclient import verify_proof
from quorix.ledger import txid

class EpochTests(unittest.TestCase):
    def test_certified_epoch_activation_and_resume(self):
        with tempfile.TemporaryDirectory() as d:
            lab=Lab(d,processes=True)
            try:
                tx=lab.submit("alice","transfer",{"to":"bob","amount":9});lab.finalize()
                old_chain,old_keys=lab.chain,lab.public.copy()
                old_proof=lab.proof("transaction",txid(tx));self.assertTrue(verify_proof(old_proof,old_keys,old_chain))
                p=lab.propose_membership("V4","V5")
                for v in ["V1","V2","V3"]:lab.approve_membership(p["id"],v)
                lab=lab.activate_membership(p["id"])
                self.assertNotEqual(lab.chain,old_chain);self.assertEqual(set(lab.public),{"V1","V2","V3","V5"})
                self.assertEqual(lab.state()["accounts"]["bob"]["balance"],10009)
                record=lab.epoch_history()[0];self.assertTrue(verify_transition(record,old_keys,old_chain))
                bad=copy.deepcopy(record);bad["body"]["new_validators"]["V5"]="00"*32
                self.assertFalse(verify_transition(bad,old_keys,old_chain))
                lab.submit("alice","transfer",{"to":"bob","amount":3});self.assertTrue(lab.autonomous()["committed"])
                self.assertEqual(lab.state()["accounts"]["alice"]["nonce"],2)
                lab.close();lab=Lab(d,processes=True);self.assertEqual(lab.state()["accounts"]["bob"]["balance"],10012)
                self.assertEqual(len(lab.epoch_history()),1)
            finally:lab.close()
    def test_reject_unapproved_epoch(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=False) as lab:
            lab.finalize()
            p=lab.propose_membership("V4","V5");lab.approve_membership(p["id"],"V1")
            with self.assertRaises(ValueError):lab.activate_membership(p["id"])
            self.assertEqual(set(lab.public),{"V1","V2","V3","V4"})
    def test_durable_old_epoch_freeze(self):
        with tempfile.TemporaryDirectory() as d:
            lab=Lab(d,processes=False)
            try:
                lab.finalize();p=lab.propose_membership("V4","V5")
                for n in ("V1","V2","V3"):lab.approve_membership(p["id"],n)
                from quorix.snapshot import export_snapshot
                from quorix.epoch import transition_body
                s=export_snapshot(lab);body=transition_body(p,lab.public,s)
                original=lab.call("V1","sign_epoch",p,s,body)
                lab.fault("crash","V1");lab.fault("restart","V1")
                self.assertEqual(lab.call("V1","sign_epoch",p,s,body),original)
                with self.assertRaises(ValueError):lab.call("V1","prevote",0,None)
            finally:lab.close()
if __name__=="__main__":unittest.main()
