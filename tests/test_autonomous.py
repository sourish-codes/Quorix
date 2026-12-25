import tempfile,unittest
from quorix.lab import Lab

class AutonomousTests(unittest.TestCase):
    def test_independent_votes_finalize(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            lab.submit("alice","transfer",{"to":"bob","amount":7})
            r=lab.autonomous(timeout_ms=350)
            self.assertTrue(r["committed"],r)
            self.assertGreaterEqual(sum(n["committed"] for n in r["validators"]),3)
            self.assertEqual({s["height"] for s in lab.statuses()},{1})
            self.assertEqual(lab.state()["accounts"]["bob"]["balance"],10007)
            self.assertTrue(all(n["error"] is None for n in r["validators"]))
    def test_proposer_crash_and_partition(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            lab.submit("alice","transfer",{"to":"bob","amount":7})
            lab.fault("crash","V1")
            self.assertTrue(lab.autonomous(timeout_ms=300)["committed"])
            lab.fault("restart","V1")
            lab.submit("alice","transfer",{"to":"carol","amount":8})
            lab.fault("partition")
            self.assertFalse(lab.autonomous(max_rounds=2,timeout_ms=180)["committed"])
            self.assertEqual(lab.best()["height"],1)
            lab.fault("heal")
            self.assertTrue(lab.autonomous(timeout_ms=350)["committed"])
            self.assertEqual({s["height"] for s in lab.statuses()},{2})
if __name__=="__main__":unittest.main()
