"""Reproducible bounded benchmark on fresh independent validator processes."""
import argparse,json,tempfile,time
from pathlib import Path
from .lab import Lab
def run(blocks=8,batch=4,processes=True,mode="controlled"):
    if type(blocks) is not int or type(batch) is not int or not 1<=blocks<=25 or not 1<=batch<=16:raise ValueError("benchmark bounds: 1-25 blocks, 1-16 transactions/block")
    if mode not in {"controlled","autonomous"} or (mode=="autonomous" and not processes):raise ValueError("invalid benchmark mode")
    t=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="quorix-bench-") as d,Lab(d,processes=processes,seed=53) as lab:
        for _ in range(blocks):
            for _ in range(batch):lab.submit("alice","transfer",{"to":"bob","amount":1})
            if not (lab.autonomous() if mode=="autonomous" else lab.finalize())["committed"]:raise RuntimeError("benchmark did not finalize")
        report=lab.report()
        report.update({"requested_blocks":blocks,"batch":batch,"mode":mode,"success":lab.best()["height"]==blocks and report["transactions"]==blocks*batch,"total_wall_seconds":round(time.perf_counter()-t,3),"validator_processes":4 if processes else 0,"note":"Process-pipe control plus authenticated TCP loopback gossip; fresh test ledger; includes consensus, SQLite and message routing, excludes UI."})
        return report
def main():
    p=argparse.ArgumentParser();p.add_argument("--blocks",type=int,default=8);p.add_argument("--batch",type=int,default=4);p.add_argument("--output");p.add_argument("--mode",choices=["controlled","autonomous"],default="controlled");a=p.parse_args()
    result=run(a.blocks,a.batch,mode=a.mode);out=json.dumps(result,indent=2)
    if a.output:Path(a.output).write_text(out+"\n",encoding="utf-8")
    print(out)
if __name__=="__main__":main()
