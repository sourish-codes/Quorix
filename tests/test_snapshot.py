import tempfile,unittest,copy
from quorix.lab import Lab
from quorix.snapshot import export_snapshot
from quorix.lightclient import verify_proof

class SnapshotTests(unittest.TestCase):
    def test_fast_sync_preserves_state_and_future_consensus(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            lab.submit("alice","transfer",{"to":"bob","amount":5});lab.finalize()
            lab.fault("crash","V1")
            for _ in range(3):
                lab.submit("alice","transfer",{"to":"bob","amount":5});self.assertTrue(lab.finalize()["committed"])
            lab.fault("fast_sync","V1")
            status=lab.call("V1","status")
            self.assertEqual(status["height"],4);self.assertEqual(status["checkpoint_height"],4)
            self.assertEqual(lab.call("V1","state")["accounts"]["bob"]["balance"],10020)
            lab.submit("alice","transfer",{"to":"bob","amount":5});self.assertTrue(lab.autonomous()["committed"])
            self.assertEqual({s["height"] for s in lab.statuses()},{5})
            self.assertTrue(verify_proof(lab.proof("state","accounts/bob"),lab.public,lab.chain))
    def test_tampered_or_rollback_snapshot_rejected(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=False) as lab:
            lab.finalize();snap=export_snapshot(lab)
            bad=copy.deepcopy(snap);bad["state"]["accounts"]["bob"]["balance"]=90000
            with self.assertRaises(ValueError):lab.call("V1","install_snapshot",bad)
            lab.finalize()
            with self.assertRaises(ValueError):lab.call("V1","install_snapshot",snap)
if __name__=="__main__":unittest.main()
