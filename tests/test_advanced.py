import unittest,tempfile,copy,json
from http.client import HTTPConnection
from quorix.lab import Lab
from quorix.crypto import canonical
from quorix.governance import verify_approvals
from quorix.ledger import txid
from quorix.lightclient import verify_proof

class AdvancedTests(unittest.TestCase):
    def test_mempool_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            with Lab(d,processes=False) as lab:lab.submit("alice","transfer",{"to":"bob","amount":12})
            with Lab(d,processes=False) as lab:
                self.assertEqual(len(lab.mempool),1);self.assertTrue(lab.finalize()["committed"])
                self.assertEqual(lab.state()["accounts"]["bob"]["balance"],10012)
            with Lab(d,processes=False) as lab:self.assertEqual(lab.mempool,[])
    def test_membership_approvals_are_real_but_not_activated(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=False) as lab:
            p=lab.propose_membership("V4","V5")
            for n in ("V1","V2"):lab.approve_membership(p["id"],n)
            self.assertFalse(verify_approvals(p,lab.public,lab.chain))
            lab.approve_membership(p["id"],"V3")
            self.assertTrue(verify_approvals(p,lab.public,lab.chain))
            with self.assertRaises(ValueError):lab.approve_membership(p["id"],"V1")
            self.assertEqual(set(lab.public),{"V1","V2","V3","V4"})
            tamper=copy.deepcopy(p);tamper["candidate"]="EVIL"
            self.assertFalse(verify_approvals(tamper,lab.public,lab.chain))
    def test_network_gossip_and_forgery_rejection(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            tx=lab.submit("alice","transfer",{"to":"bob","amount":1})
            r=lab.round();self.assertTrue(r["committed"])
            counters=lab.report()["peer_transport"]
            self.assertTrue(all(c["sent_bytes"]>0 and c["received_unique_bytes"]>0 for c in counters.values()))
            v=copy.deepcopy(r["votes"][0]);v["sig"]="00"*64
            addr=lab.call("V2","address");conn=HTTPConnection(addr["host"],addr["port"],timeout=3)
            conn.request("POST","/message",body=canonical(v),headers={"Content-Type":"application/json"})
            response=conn.getresponse();self.assertEqual(response.status,400);response.read();conn.close()
            self.assertGreater(lab.call("V2","stats")["rejected_messages"],0)
            self.assertTrue(verify_proof(lab.proof("transaction",txid(tx)),lab.public,lab.chain))
    def test_two_two_partition_over_real_transport(self):
        with tempfile.TemporaryDirectory() as d,Lab(d,processes=True) as lab:
            lab.submit("alice","transfer",{"to":"bob","amount":8})
            lab.fault("partition");self.assertFalse(lab.finalize(2)["committed"])
            lab.fault("heal");self.assertTrue(lab.finalize()["committed"])
            self.assertEqual({s["height"] for s in lab.statuses()},{1})

if __name__=="__main__":unittest.main()
