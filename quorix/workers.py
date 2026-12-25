"""Independent validator processes with bounded authenticated-message transport.

The harness routes signed payloads through process pipes, including delays and
partitions. No public socket or unrestricted remote execution endpoint.
"""
import multiprocessing as mp
from .node import Validator
from .peer import PeerMailbox
from .autonomous import AutonomousRound

ALLOWED={"status","state","blocks","proposal","prevote","precommit","commit","equivocate","approve_membership","certified_snapshot","install_snapshot","epoch_status","sign_epoch"}
def _worker(conn,params):
    node=None;peer=None;auto=None
    try:
        node=Validator(**params)
        peer=PeerMailbox(params["node"],params["validators"],params["chain"])
        auto=AutonomousRound(node,peer)
        conn.send(("ok",node.status()))
        while True:
            if auto.running:
                auto.tick()
                if not conn.poll(.025):continue
            try:method,args=conn.recv()
            except EOFError:break
            if method=="close":break
            try:
                if method=="auto_start":result=auto.start(*args)
                elif method=="auto_status":result=auto.status()
                elif method=="auto_stop":result=auto.stop()
                elif method in {"address","gossip","inbox","stats","configure_impairment"}:result=getattr(peer,method)(*args)
                elif method in ALLOWED:result=getattr(node,method)(*args)
                else:raise ValueError("unsupported operation")
                conn.send(("ok",result))
            except Exception as exc:conn.send(("error",f"{type(exc).__name__}: {exc}"))
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        try:conn.send(("error",str(exc)))
        except Exception:pass
    finally:
        if peer:peer.close()
        if node:node.close()
        conn.close()

class ProcessValidator:
    def __init__(self,params):
        self.params=params;self.ctx=mp.get_context("spawn");self.process=None;self.conn=None
        self.start()
    def start(self):
        if self.process is not None and self.process.is_alive():return
        self.conn,child=self.ctx.Pipe()
        self.process=self.ctx.Process(target=_worker,args=(child,self.params),name=f"Quorix-{self.params['node']}",daemon=True)
        self.process.start();child.close()
        if not self.conn.poll(10):
            self.stop();raise TimeoutError("validator startup timed out")
        kind,result=self.conn.recv()
        if kind!="ok":
            self.stop();raise ValueError(result)
    def call(self,method,*args):
        if not self.process or not self.process.is_alive():raise RuntimeError("validator offline")
        self.conn.send((method,args))
        if not self.conn.poll(10):raise TimeoutError("validator operation timed out")
        kind,result=self.conn.recv()
        if kind!="ok":raise ValueError(result)
        return result
    def stop(self,hard=False):
        if self.process is None:return
        if self.process.is_alive():
            if not hard:
                try:self.conn.send(("close",()))
                except (BrokenPipeError,OSError):pass
                self.process.join(1)
            if self.process.is_alive():self.process.terminate();self.process.join(3)
        if self.conn:self.conn.close()
        self.process.close();self.process=None;self.conn=None
