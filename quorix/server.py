"""Loopback-only dev server. No public deployment or real financial assets."""
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit
import argparse,json,threading,uuid
from datetime import datetime,timezone
from .lab import atomic_write
from .lab import Lab
from .lightclient import verify_proof
from .snapshot import export_snapshot,verify_snapshot
from .benchmark import run
from .crypto import canonical

WEB=Path(__file__).resolve().parents[1]/"web"
class App:
    def __init__(self,lab):
        self.lab=lab;self.lock=threading.Lock();self.benchmark_path=lab.base/"benchmark-history.json"
        self.benchmarks=json.loads(self.benchmark_path.read_text()) if self.benchmark_path.exists() else []
        self.last_benchmark=self.benchmarks[-1]["report"] if self.benchmarks else None
    def route(self,path,data=None):
        lab=self.lab
        with self.lock:
            if path=="/api/status":return lab.status()
            if path=="/api/health":return {"healthy":True,"chain":lab.chain,"mode":"local educational network"}
            if path=="/api/transactions":return {"transaction":lab.submit(data["sender"],data["kind"],data["args"]),"status":lab.status()}
            if path=="/api/autonomous":return {"result":lab.autonomous(data.get("max_rounds",5),data.get("timeout_ms",350)),"status":lab.status()}
            if path=="/api/round":return {"round":lab.round(),"status":lab.status()}
            if path=="/api/finalize":return {"result":lab.finalize(data.get("max_rounds",8)),"status":lab.status()}
            if path=="/api/impairment":return {"status":lab.configure_impairment(data.get("drop_pct",0),data.get("delay_ms",0),data.get("seed",0))}
            if path=="/api/fault":return {"status":lab.fault(data["action"],data.get("node"))}
            if path=="/api/proof":
                bundle=lab.proof(data["kind"],data["id"]);return {"bundle":bundle,"verified":verify_proof(bundle,lab.public,lab.chain)}
            if path=="/api/verify":return {"verified":verify_proof(data["bundle"],lab.public,lab.chain)}
            if path=="/api/governance/activate":
                self.lab=lab.activate_membership(data["id"]);return {"status":self.lab.status()}
            if path=="/api/governance/propose":return {"proposal":lab.propose_membership(data["replace"],data["candidate"]),"status":lab.status()}
            if path=="/api/governance/approve":return {"proposal":lab.approve_membership(data["id"],data["node"]),"status":lab.status()}
            if path=="/api/snapshot":
                snap=export_snapshot(lab);return {"snapshot":snap,"verified":verify_snapshot(snap,lab.public,lab.chain)}
            if path=="/api/benchmark":
                self.last_benchmark=run(data.get("blocks",4),data.get("batch",4),mode=data.get("mode","controlled"));self.benchmarks.append({"id":uuid.uuid4().hex,"created_at":datetime.now(timezone.utc).isoformat(),"report":self.last_benchmark});self.benchmarks=self.benchmarks[-20:];atomic_write(self.benchmark_path,self.benchmarks);return {"report":self.last_benchmark,"history":self.benchmarks}
            if path=="/api/benchmark/latest":return {"report":self.last_benchmark,"history":self.benchmarks}
            raise KeyError("unknown endpoint")

def make_server(lab,port=8006):
    app=App(lab)
    static={"/":"index.html","/workspace":"workspace.html","/style.css":"style.css","/app.js":"app.js","/proof.js":"proof.js"}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,fmt,*args):pass
        def _host_allowed(self):
            port=self.server.server_port
            return self.headers.get("Host","") in {f"127.0.0.1:{port}",f"localhost:{port}"}
        def _response(self,status,body,kind="application/json"):
            self.send_response(status);self.send_header("Content-Type",kind+"; charset=utf-8");self.send_header("Content-Length",str(len(body)));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");self.send_header("X-Frame-Options","DENY");self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");self.end_headers()
            self.wfile.write(body)
        def json(self,status,obj):self._response(status,canonical(obj))
        def do_GET(self):
            if not self._host_allowed():return self.json(403,{"error":"loopback host required"})
            path=urlsplit(self.path).path
            if path in static:
                f=WEB/static[path]
                try:body=f.read_bytes()
                except OSError:return self.json(404,{"error":"page not available"})
                ct="text/html" if f.suffix==".html" else "text/css" if f.suffix==".css" else "text/javascript"
                return self._response(200,body,ct)
            if path not in {"/api/status","/api/health","/api/benchmark/latest"}:return self.json(404,{"error":"not found"})
            try:return self.json(200,app.route(path))
            except (ValueError,RuntimeError) as exc:return self.json(409,{"error":str(exc)})
        def do_POST(self):
            if not self._host_allowed():return self.json(403,{"error":"loopback host required"})
            origin=self.headers.get("Origin")
            if self.headers.get("X-Quorix-Lab")!="1" or (origin and origin not in {f"http://127.0.0.1:{self.server.server_port}",f"http://localhost:{self.server.server_port}"}):
                return self.json(403,{"error":"origin or lab header rejected"})
            try:
                length=int(self.headers.get("Content-Length","0"))
                if not 0<length<=1_000_000:raise ValueError("invalid body length")
                self.connection.settimeout(10);data=json.loads(self.rfile.read(length))
                if not isinstance(data,dict):raise ValueError("JSON object required")
                path=urlsplit(self.path).path
                if path not in {"/api/transactions","/api/autonomous","/api/round","/api/finalize","/api/fault","/api/impairment","/api/proof","/api/verify","/api/snapshot","/api/benchmark","/api/governance/propose","/api/governance/approve","/api/governance/activate"}:return self.json(404,{"error":"not found"})
                return self.json(200,app.route(path,data))
            except (ValueError,KeyError,TypeError,OverflowError) as exc:return self.json(400,{"error":str(exc)})
            except (OSError,RuntimeError,TimeoutError) as exc:return self.json(409,{"error":str(exc)})
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler);server.daemon_threads=True;server.app=app
    return server

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8006);parser.add_argument("--data",default=".quorix");parser.add_argument("--inline",action="store_true",help="test-only: use in-process validator objects instead of separate TCP-gossip workers")
    args=parser.parse_args()
    with Lab(args.data,processes=not args.inline) as lab:
        server=make_server(lab,args.port);print(f"Quorix: http://127.0.0.1:{server.server_port} (local educational network)",flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass
        finally:server.server_close();server.app.lab.close()
if __name__=="__main__":main()
