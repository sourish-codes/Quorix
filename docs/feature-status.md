# Feature status: v0.2 development checkpoint

| Planned group | Implementation and honest scope |
|---|---|
| Signed transactions, linked blocks and Merkle proofs | Standard Ed25519, SHA-256 commitments, tested against tampering |
| Four validators, quorum and round changes | Controlled rounds and independently driven validator mode over real loopback gossip |
| Deterministic contracts and persistent ledger | Per-node SQLite state, signed vote and lock persistence |
| Fault Lab | Real process crash/restart, partition, conflicting proposals |
| Tests, benchmarks and CI | 32 Python tests and five JS proof assertions passed on both cloud and Windows; CI configured, remote not run |
| Mempool and replay protection | Persistent pool with nonces, signatures, bounds and deterministic validation |
| Light-client verification | Python and JavaScript verify signatures and Merkle inclusion against trusted keys |
| Leader rotation and equivocation evidence | Round rotation, independently observed signed conflicts, evidence retained |
| Recovery and state synchronization | Certified chain replay, verified checkpoint export and install; historical gaps retained |
| Block/transaction explorer | Searchable block history and full transaction IDs |
| Consensus replay and benchmark comparisons | Event trace, bounded saved isolated benchmark history and comparisons |
| Role-restricted assets | Synthetic issuer/owner authorization, transfer and balances |
| Governance | Quorum-signed proposals plus controlled signed epoch migration; old committee frozen |
| Contract VM | Bounded instructions, stack and arithmetic; namespaced state |
| Authenticated P2P network | Independent loopback TCP peer mailboxes; static discovery/configuration via lab |
| State proofs | Certified inclusion for account, asset and storage records |
| Consensus testing | Seeded fault schedules and local loss/jitter with tested safety invariants, not formal model checking |
| Network profiler | Actual signed-message payload counters, rejected/dropped messages, SQLite storage, measured latency and throughput |

The 18 groups are implemented within an explicitly bounded local educational scope. No claim of production readiness or proof for all asynchronous executions. Windows verification passed and all 11 workspace views loaded without browser console errors during navigation on 26 December 2026. GitHub CI has not yet run remotely.
