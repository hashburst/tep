# R7-C6 | Native continuity on four independent peers

> Historical draft. [R7-C12](PEER-QUORUM-R7C12.md) supersedes the four-online requirement with certified quorum.

Review candidate on top of R7-C5. No activation or on-host changes.

## Entry boundary

The local node owns its ledger. Reuse its G4 evidence digest and checkpoint ID, native predecessor receipt and durable head. Each peer independently checks those inputs with local_g4. Deriving these pins from the incoming proposal would invalidate the independence of the check. A missing predecessor must stop the round. G4 identifies genesis and membership, but does not prove a specific later head. The G7 acceptance block and the 9001 raw CBOR file remain excluded. Prefixing an identifier or constructing a new initial checkpoint would not recover that history.

Open a separate private FederatedLedger journal at the verified predecessor. Each peer needs a single writer, its own existing signer and persistent anti-equivocation store. Keep all other signing paths on the same lock policy and namespace. Do not initialize a fresh lock database for a deployed identity. The optional protocol is transport independent. A production integration must use authenticated peer sessions, bounded inputs, node-local key custody and the existing vote-lock history. It must not expose a generic signing endpoint.

## Round

1. Build PeerRound from locally validated records at the current head. Each peer recomputes CG-WESO and generates a native vote through its signer after obtaining the persistent lock.
2. Exchange the signed votes. Verify the same exact QC before acknowledging it. Although two valid triples can sign the same block, their QC digests differ. The additional acknowledgement is a proposed opt-in safeguard scoped to genesis, parent and exact successor. It does not change the native block, QC or checkpoint encoding. The deployment has not adopted this extension.
3. Exchange acknowledgements. With at least three distinct valid native votes and three matching receipt acknowledgements, finalize locally. Persist confirmations.bin alongside the native receipt and candidate in the same staged directory. Reopen using the locally retained durable head. The application must keep its head synchronized with completed commits. Any discrepancy or incomplete stage stops recovery.
4. An offline peer verifies and applies the same records, votes and confirmations in order, without re-signing old heights. Never install a peer's state directory. A split without a qualifying certificate must stall. Conflicting proposed subsets can also stall if confirmations split. The API does not implement a view-change protocol or guarantee liveness in that case. Never erase locks to make a retry succeed.
5. Convergence checks a fresh challenge from the predecessor against the local successor and four distinct signed replies to the same nonce within 30 seconds. All four must agree on the exact candidate. A three-vote certificate establishes quorum, and four fresh replies establish the separate convergence result. Neither an isolated run nor an archived challenge proves current production liveness.

## Reproduction

From an isolated checkout with Python 3.12 and requirements-rc1.txt installed, run

    python -B -m unittest discover -s tests -p test_peer_finality.py -v

The test starts four Python processes, each with a separate key, journal and UDP loopback socket. The harness shares only ports and public keys. Synthetic membership and prior evidence are confined to the worker. The peers use a predetermined test schedule for delivery and selection of the exact QC. They simulate 2+2 delivery, restore three voters, admit a lagging fourth peer to catch up, and use another triple at the next height. They verify challenge freshness, duplicate handling, conflicting QC rejection, matching heads after reopening, missing confirmations and modified signatures. No production key, service, workflow on a remote validator or live network is used. Both test successors are empty blocks.

For rollback discard only isolated test state and close the candidate writer. Preserve all real receipts, journals and vote locks. Leave the historical identities, G4, 1337, 47777/UDP, 47778/local TCP, 48009 and 48029 unchanged. This branch provides no route to activate a node or admit .151.
