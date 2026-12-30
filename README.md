# Quorix

[![Quorix checks](https://github.com/sourish-codes/Quorix/actions/workflows/ci.yml/badge.svg)](https://github.com/sourish-codes/Quorix/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A local-first permissioned distributed-ledger engineering lab by Sourish Saha.**

Quorix implements signed transactions, deterministic contracts, independently persisted validators, quorum certificates, authenticated TCP loopback gossip and controllable fault experiments. The original round-by-round lab remains available; the new validator-driven mode independently runs local consensus timeouts inside each process. It also supports certified epoch migration, verified checkpoint synchronization, seeded network impairment and persistent isolated benchmark comparisons.

It is an educational BFT-inspired implementation, not a cryptocurrency, financial service, production consensus system, or formally verified protocol.

## Start on Windows

Requires Python 3.11+ (3.14 works when cryptography is installed). Create a project-local environment and use its interpreter directly; PowerShell activation is optional.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m quorix.server --port 8006
```

Open <http://127.0.0.1:8006/>. Keep the terminal open; Ctrl+C stops the local network. No Docker, paid cloud resources, or real cryptocurrency required.

## Experiments

1. **Transactions:** sign a synthetic transfer from Alice to Bob; finalize in controlled mode or choose Autonomous consensus. Verify the new balance.
2. **Proofs:** generate a state inclusion proof for `accounts/bob`, verify Ed25519 commit signatures and the Merkle path independently in JavaScript, then tamper and verify again.
3. **Fault Lab:** partition the network 2+2; the three-signature quorum cannot form. Heal, then run consensus again. Crash the proposer and observe the next proposer. Try seeded packet loss and jitter, then heal.
4. **Checkpoint sync:** crash one validator, finalize more blocks using three nodes, and use Fast checkpoint sync to install a verified state commitment in the returning validator.
5. **Contracts:** issue a synthetic asset as Alice, transfer it as the owner, or execute a bounded deterministic arithmetic/storage VM.
6. **Governance:** finalize a clean checkpoint, create a validator replacement proposal, collect three independent signatures, then activate a new epoch. All four old validators must be connected and at the same clean certified height. The old epoch is durably frozen; the new epoch has a new chain domain and height starts at zero, with all balances, nonces and assets carried forward. Previous epoch databases and transition certificates are retained.
7. **Benchmarks:** run fresh isolated controlled and validator-driven networks, compare saved runs, inspect message counters, storage growth, p50/p95 latency and throughput.

## Verification

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --check web/app.js
node --check web/proof.js
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe tests/proof_fixture.py | node tests/test_proof.mjs
```

Verified on the development computer and on Windows (26 December 2026): **32 Python tests** and **5 independent JavaScript proof assertions** passed. All 11 workspace views loaded in the browser with no console errors during navigation. GitHub Actions verified the v0.2.0 release commit on 30 December 2026: all four matrix jobs passed on Ubuntu and Windows with Python 3.11 and 3.14, including the Python suite, JavaScript syntax checks and independent proof verification. See the [successful release CI run](https://github.com/sourish-codes/Quorix/actions/runs/52749212553).

### Observed development-computer benchmark

Both modes ran on fresh isolated four-process networks, 8 finalized blocks, 4 transactions per block, 32/32 transactions.

| Mode | p50 finality | p95 finality | Observed throughput |
|---|---:|---:|---:|
| Controlled | 152.284 ms | 188.652 ms | 25.81 tx/s |
| Validator-driven | 167.293 ms | 515.837 ms | 15.86 tx/s |

These are bounded local experimental results, not laptop or production-cloud capacity. Reports: [controlled](benchmarks/controlled-v02.json), [validator-driven](benchmarks/autonomous-v02.json). The benchmark is reproducible:

```
python -m quorix.benchmark --blocks 8 --batch 4 --mode autonomous --output benchmarks/local.json
```

### Observed laptop Windows benchmark (26 December 2026)

The same bounded benchmark ran on the local Windows laptop, with four independent validator processes and fresh isolated test state.

| Mode | p50 finality | p95 finality | Observed throughput | Transactions |
|---|---:|---:|---:|---:|
| Controlled | 247.627 ms | 341.708 ms | 15.2 tx/s | 32/32 |
| Autonomous | 451.925 ms | 518.7 ms | 10.6 tx/s | 32/32 |

Reports: [Windows controlled](benchmarks/windows-controlled-v02.json), [Windows validator-driven](benchmarks/windows-autonomous-v02.json). These are measured local lab results, not production capacity.

## Scope and limitations

See [architecture](docs/architecture.md), [feature status](docs/feature-status.md), and [security notes](docs/security.md).

The supported educational workflow uses four equal-weight nodes, local controlled start/configuration, authenticated loopback peers, bounded timeouts and fault scenarios. Validator-driven mode makes each node's own phase/timing decisions from its received messages, but peer discovery remains static and the controller coordinates experiment starts and partition configuration. There is no formal proof for arbitrary Byzantine asynchronous schedules, external production network deployment, encrypted private channels, non-inclusion proofs, uninterrupted dynamic-membership consensus, or real money. Epoch replacement is deliberate certified migration with an old-epoch freeze; checkpoint sync preserves state but does not reconstruct omitted historical blocks. Benchmark results describe the observed local runs.

Further research (not required for this scoped educational release): formal model checking, arbitrary adversarial asynchronous schedules, automatic peer discovery, proof-of-absence, zero-knowledge and cross-chain interoperability.

Protocol inspiration: Buchman, Kwon and Milosevic, [The latest gossip on BFT consensus](https://arxiv.org/abs/1807.04938).

Built by Sourish Saha | GitHub: sourish-codes.
