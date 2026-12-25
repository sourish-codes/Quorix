# Security and threat model

**Local educational test network only.** No real currency, personal records, credentials or production use. Loopback-only addresses, machine-generated unencrypted test keys excluded from Git, bounded requests, explicit Origin and Host checks on mutations, known-signer peer message validation and deduplication. Do not expose the development server publicly.

Four fixed equal-weight validators per epoch. A quorum requires three distinct valid signatures; two groups of two cannot finalize. Durable single vote records and locks prevent the honest validator from re-signing conflicting values in a slot, including after a restart. Current protocol tests cover constrained fault cases and seeded loss/jitter; they are not a mathematical proof and do not cover every adversarial timing, key compromise or arbitrary Byzantine scheduler.

A light client requires a trusted chain/committee anchor (the UI initially takes it from the local server). A certified checkpoint signs a state root; it does not prove availability of every old block. Reconfiguration uses a deliberate signed epoch migration at a clean boundary with an old committee freeze. Historical databases stay intact. No public peer discovery, secure key custody, external transport authentication, production multi-party administration or financial security guarantees.

Do not erase the old epoch freeze or recreate keys to force reconfiguration. If interrupted after signing, retry the same transition against the retained checkpoint.
