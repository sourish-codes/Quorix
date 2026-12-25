# Architecture

Clients submit synthetic signed transactions to a validated persistent mempool. A block contains at most 64 transactions and a hash-linked canonical header with a transaction Merkle root and deterministic state commitment. Validators maintain independent private Ed25519 identities, SQLite logs, state and durable single-vote records. Signed proposals, prevotes and precommits bind chain, height, round, phase and value. Three distinct trusted equal-weight signers are required within a four-member committee.

## Two consensus execution modes

Controlled mode uses the lab harness to schedule each phase, useful for inspecting individual votes and reproducing small scenarios. Autonomous mode starts one bounded height experiment, then **each worker locally chooses when to propose, prevote, precommit, rotate, or commit**, based on its monotonic clock, local state and authenticated mailbox. The harness configures the peer groups and observes results. It does not issue the phase-specific votes in autonomous mode. Earlier valid-round proofs and durable locks guide new-round proposals. Every worker independently verifies signed quorum data before a commit. Timers back off on subsequent rounds. There is no claim of production liveness or safety under arbitrary asynchronous malicious scheduling.

Transport: process pipes provide bounded lab controls, and independent TCP HTTP loopback mailboxes authenticate and deduplicate signed consensus messages. Static peer-address discovery is configured at the start of each experiment. The Fault Lab constrains connectivity, can kill individual worker processes, inject conflicting signed proposals and apply seeded message loss and bounded jitter. Received-message evidence and real byte counters support experimentation.

## Certified recovery

Each validator persists committed blocks, its state, latest lock and signed votes. A recovering validator can replay independently verified contiguous commits. Fast checkpoint import instead validates the certified block header, state commitment and precommit certificate. It cannot go backwards or replace a conflicting finalized tip. Snapshot import records a checkpoint rather than deleting old blocks, so omitted intermediate history may be unavailable on that validator; subsequent blocks verify against the checkpoint. The lab prefers full-history peers and falls back to a signed checkpoint when a contiguous replay is unavailable.

## Epoch migration

A membership proposal is bound to the current public validator set and chain. At a common finalized checkpoint, at least three signed approvals certify a replacement candidate. Activation requires all old validators online, no pending votes at future heights, no pending transactions or injected faults, and a matching certified state. Old validators durably sign exactly one transition for the old epoch and refuse future proposal/vote/commit operations after freezing. The transition certificate binds the checkpoint hash and root, old set and next public set. The next epoch has a new chain domain derived from the transition, a fresh directory, new membership and carried state. The old epoch is retained, and restart verifies the signed transition lineage with prior trusted keys. Heights are **epoch-local**. A partially signed transition must be retried unchanged; it is not reversible by deleting the freeze or restoring an old database. This is deliberate migration, not uninterrupted production reconfiguration.

## Deterministic execution and proofs

Synthetic balances are bounded integers, nonces prevent replay, asset issue/transfer checks authorization and the interpreter permits only bounded arithmetic with sender-owned storage. Contract VM has no filesystem, network, ambient clock, arbitrary evaluation or code execution. Merkle proofs use domain-separated SHA-256 leaves/branches and are verified against a header and certificate. An independently trusted validator set and chain domain are required. JavaScript and Python check proofs separately. Proof-of-absence is out of scope.

## Observability

The UI has eleven modules. Consensus trace records observed local events; throughput/latency use observed timing, not simulated figures. An isolated benchmark creates a fresh network and separate database directory; reports are persisted and limited to recent runs. Runtime state and generated test keys are excluded from Git.
