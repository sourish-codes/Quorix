import tempfile,threading,unittest,json
from urllib.request import urlopen,Request
from urllib.error import HTTPError
from quorix.lab import Lab
from quorix.server import make_server
from quorix.snapshot import export_snapshot,verify_snapshot
from copy import deepcopy

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.lab=Lab(self.tmp.name,processes=False);self.server=make_server(self.lab,0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start();self.base=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.lab.close();self.tmp.cleanup()
    def get(self,path):
        with urlopen(self.base+path,timeout=10) as response:return json.load(response)
    def post(self,path,data,origin=None,header=True):
        headers={"Content-Type":"application/json"}
        if header:headers["X-Quorix-Lab"]="1"
        if origin:headers["Origin"]=origin
        req=Request(self.base+path,data=json.dumps(data).encode(),headers=headers)
        with urlopen(req,timeout=10) as response:return json.load(response)
    def test_api_workflow(self):
        self.assertTrue(self.get("/api/health")["healthy"])
        self.post("/api/transactions",{"sender":"alice","kind":"transfer","args":{"to":"bob","amount":30}})
        r=self.post("/api/finalize",{});self.assertTrue(r["result"]["committed"])
        self.assertEqual(r["status"]["state"]["accounts"]["bob"]["balance"],10030)
        snap=self.post("/api/snapshot",{})["snapshot"]
        self.assertTrue(verify_snapshot(snap,self.lab.public,self.lab.chain))
        tampered=deepcopy(snap);tampered["state"]["accounts"]["bob"]["balance"]=999
        self.assertFalse(verify_snapshot(tampered,self.lab.public,self.lab.chain))
        self.assertTrue(self.post("/api/proof",{"kind":"state","id":"accounts/bob"})["verified"])
    def test_origin_and_header_validation(self):
        for args in ({"origin":"https://example.org"},{"header":False}):
            with self.assertRaises(HTTPError) as error:self.post("/api/round",{},**args)
            self.assertEqual(error.exception.code,403)
    def test_ui_served(self):
        for path in ("/","/workspace","/style.css","/app.js","/proof.js"):
            with urlopen(self.base+path) as response:self.assertEqual(response.status,200)
