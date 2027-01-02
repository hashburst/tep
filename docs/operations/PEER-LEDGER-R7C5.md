# R7-C5 peer-local finality and presence integration

Draft library integration. No default startup, release change, external controller, enrollment or deployment. Pair with hashburst/node-installer PR 58 at aa16a2eb46555c4abdee14150f1db14a37ddfbef.

## Existing ledger

Every node uses its own retained ledger. local_g4 accepts its public evidence, locally retained evidence hash, checkpoint ID and native receipt. Do not copy trust pins from the peer response. The G4 genesis commits all four historical keys. Possession of a ledger gives a node independent verification, never another node's voting rights. G7 acceptance material and raw CBOR are not operational predecessor receipts. Missing local history must stop initialization. No fallback genesis, controller key, conversion or first-boot key generation is part of this flow.

## Finality

Use PeerLedger with a separate absolute private 0700 directory and the head retained by the local ledger. One writer owns the directory lock. Keep the original receipt immutable. prepare verifies the record and runs CG-WESO. Existing validator processes retain their keys, vote locks and anti-equivocation obligations. Feed externally collected native FinalityVote objects to commit. It repeats preparation, checks the QC through the native finalizer and persists a private height directory. After commit synchronize the node's durable head before reopening. A mismatch or interrupted staging stops recovery for reconciliation. Never truncate finalized history or undo vote locks.

The persisted membership projection is derived from G4. review_transitions checks a ledger-bound governance state and prior-set votes without switching the active set. G2 v2 is not a transition out of G4. A future validator set change needs protocol support in the follower. No unilateral override is provided. This version accepts empty blocks or a single directory commitment with a strictly increasing sequence. It is not a general transaction writer.

Export is separate from finality. Pass the returned inputs to export with local disclosure permission, a checkpoint-addressed destination in a private folder and the reviewed exact registry commitment when present. The disclosure check protects local data. It grants no governance rights. Existing mainnet_live.State and Publisher handle peer checkpoint requests and verify fresh attestations.

## Peer transport

Use PeerDirectory with the local State, a content-addressed payload callback and an opt-in PresenceEngine. The latter requires existing node ID, peer ID and X25519 public key matching the ledger. Install view.responder(identity, signed_reach, sign) as engine.presence_handler using local reachability and a local Ed25519 signer. Run refresh periodically from a worker separate from the UDP receive loop. Do not pass an address supplied by the requester to the signer. Each commitment can have a different member as author. The snapshot must be committed by a finalized block. Author signature alone never establishes membership. A fresh challenge binds the observed APP sender, key, checkpoint, endpoint and nonce. Heartbeat and relay responses are excluded.

The existing pinned publisher API remains available for compatibility in a separate directory. Never share its sequence journal with the peer mode. admission_preview checks only an already-bound local identity, including on a future .151 instance. It cannot authorize itself, enroll, vote, install or start anything. Never infer node identity from an IP suffix.

## Isolated checks

Use Python 3.12 with requirements-rc1.txt. From the TEP checkout run

    PYTHONPATH=src:tests python -B -m unittest -v test_peer_runtime
    PYTHONPATH=/path/to/node-installer python -B tools/r7c5_pair.py

The second check uses the companion checkout including its tests. It exercises real loopback UDP and HTTP with disposable identities, rejects public publication of loopback endpoints and does not contact the fleet. No private identity belongs in this repository.

## Rollback and scope

Discard the isolated test directories or close the trial writer and remove the opt-in binding. No production rollback is needed. Any future integration must preserve durable receipts, membership history, vote locks, local signer counters, legacy 1337, UDP 47777, local TCP 47778 and separated 48009/48029. No remote activation, mining, wallet, payout or migration is authorized here.
