import tempfile,unittest
from quorix.lab import Lab

class ImpairmentTests(unittest.TestCase):
    def test_seeded_loss_then_recovery(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            lab.submit("alice","transfer",{"to":"bob","amount":9})
            lab.configure_impairment(40,15,12345)
            r=lab.autonomous(max_rounds=2,timeout_ms=250)
            self.assertGreater(sum(c["dropped_messages"] for c in lab.report()["peer_transport"].values()),0)
            # If quorum was achieved, every observed finalized tip is the same.
            self.assertLessEqual(len({s["hash"] for s in lab.statuses() if s["height"]==lab.best()["height"]}),1)
            lab.fault("heal")
            if not r["committed"]:self.assertTrue(lab.autonomous()["committed"])
            self.assertEqual({s["height"] for s in lab.statuses()},{1})
            self.assertEqual(lab.state()["accounts"]["bob"]["balance"],10009)
    def test_autonomous_equivocation_keeps_safety(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            lab.submit("alice","transfer",{"to":"bob","amount":1})
            lab.fault("equivocate","V1")
            res=lab.autonomous(timeout_ms=300)
            self.assertTrue(any(e["type"]=="proposal_equivocation" for e in lab.evidence))
            lab.fault("heal")
            if not res["committed"]:self.assertTrue(lab.autonomous()["committed"])
            self.assertEqual(len({s["hash"] for s in lab.statuses()}),1)
if __name__=="__main__":unittest.main()
