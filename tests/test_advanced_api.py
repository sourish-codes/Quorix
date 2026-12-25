import tempfile,threading,unittest,json
from urllib.request import urlopen,Request
from quorix.lab import Lab
from quorix.server import make_server

class AdvancedApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.lab=Lab(self.tmp.name,processes=True);self.server=make_server(self.lab,0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start();self.base=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.server.app.lab.close();self.tmp.cleanup()
    def post(self,path,data):
        req=Request(self.base+path,data=json.dumps(data).encode(),headers={"Content-Type":"application/json","X-Quorix-Lab":"1"})
        with urlopen(req,timeout=60) as r:return json.load(r)
    def get(self,path):
        with urlopen(self.base+path,timeout=10) as r:return json.load(r)
    def test_autonomous_epoch_and_saved_benchmark(self):
        self.post("/api/transactions",{"sender":"alice","kind":"transfer","args":{"to":"bob","amount":3}})
        self.assertTrue(self.post("/api/autonomous",{})["result"]["committed"])
        p=self.post("/api/governance/propose",{"replace":"V4","candidate":"V5"})["proposal"]
        for node in ("V1","V2","V3"):self.post("/api/governance/approve",{"id":p["id"],"node":node})
        s=self.post("/api/governance/activate",{"id":p["id"]})["status"]
        self.assertEqual(s["epoch"],1)
        self.assertEqual(s["state"]["accounts"]["bob"]["balance"],10003)
        self.assertEqual({x["node"] for x in s["validators"]},{"V1","V2","V3","V5"})
        bench=self.post("/api/benchmark",{"blocks":1,"batch":1,"mode":"autonomous"})
        self.assertTrue(bench["report"]["success"])
        self.assertEqual(bench["report"]["mode"],"autonomous")
        self.assertEqual(len(self.get("/api/benchmark/latest")["history"]),1)
        from quorix.server import App
        self.assertEqual(len(App(self.server.app.lab).benchmarks),1)
if __name__=="__main__":unittest.main()
