# R7-C8 | First native successor after recovery

> Historical draft. [R7-C12](PEER-QUORUM-R7C12.md) supersedes the four-online requirement with certified quorum.

Draft library only. No daemon, production signer, remote collector or deployment. The test extends the four-process loopback exercise in test_peer_finality.py. Each process owns only its disposable key. Run with Python 3.12 and requirements-rc1.txt installed.

    PYTHONPATH=src python -B -m unittest discover -s tests -p test_peer_finality.py -v

## Entry conditions

Follow PEER-RECOVERY-R7C7.md independently on each peer. Require a completed recovery and a reopened FederatedLedger at the exact independently retained head, including at least one confirmed successor. The caller is responsible for authenticating the retained head and lock digest, preserving the original exclusive signer and enforcing single-writer access across processes and all replicas. The library cannot detect an externally rolled back pair of pins and files. Never calculate trust pins from an incoming copy. The test derives pins locally before each exercise because it creates its own history.

Stop on missing receipts, unresolved governance transitions, stale pins or missing signer state. The original G4 set and native profile are mandatory. Neither historical G7 nor a signed plan can initialize the journal. Do not select a new genesis or invent a predecessor. Do not call a real signer without separate production authorization.

## One empty successor

Each peer constructs Resumption with its reopened ledger, retained (count, binary ID), local binary validator ID, private vote-lock path, independently retained binary SHA256 and local signing callback. Exchange all four nonces over authenticated bounded channels. Each peer answers each challenge before entering vote. Replies bind the challenge to the local G4 genesis, set, exact parent and prepared native vote. Readiness is distinct from a native signature. The round expires after 30 seconds.

Exchange vote outputs. For this first round all four votes are required before acknowledgment. Every peer verifies all four and selects the same three by ascending binary validator ID. This is a conservative availability constraint specific to resumption. Native quorum remains three. Exchange acknowledge outputs and finalize with at least three distinct confirmations for that exact receipt. A native vote can already contribute to a valid QC. Do not treat signing as a reversible dry run.

Close and reopen at the new pinned receipt. Use a fresh Convergence challenge per peer and compare the four signed replies against the persisted candidate. Retain the QC, confirmations, new head, updated lock digest and fresh evidence independently. The caller must handle durable pin updates and interruption recovery before any operational integration. The API does not activate or switch a ledger.

## Interruption

Halt on disagreement or timeout. Preserve the source, recovered journal, lock file, votes and any partial evidence. Reconcile outstanding signatures before retrying. Never reset locks, roll back a signed height or revert to a stale writer. Quarantine incomplete copies. No port, service or installer change is required for CI. Synthetic counts 8 through 11 do not represent production progress.
