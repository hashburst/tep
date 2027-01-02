# R7-C7 | Independent recovery and continuity review

> Historical draft. [R7-C12](PEER-QUORUM-R7C12.md) supersedes the four-online requirement with certified quorum.

Draft. No host inspection, startup, vote, signature generation, deployment or switch of active state.

## Evidence boundary

The four host ZIPs of G6 run 41230562342 contain before.json, after.json and g6-audit.jsonl. Their identity pairs match G4. They record a sandbox restore, without a native chain. G7 run 41235551083 records an acceptance exercise at count 9001. That raw checkpoint and its block remain excluded from operational recovery. A G4 genesis is not an authenticated later ledger head.

## Existing history

Each peer runs peer_recovery.recover locally against an isolated, private workspace. Pass independently retained evidence SHA256 and checkpoint ID as pins, original public evidence and original native receipt bytes. Supply the locally retained high-water mark and expected target as pairs of count and binary checkpoint ID. Never derive all these values from a peer's incoming archive.

Supply an ordered iterable of Segment objects, one for each height after the anchor through the target. Segment.read expects a physical absolute directory of private files. Include candidate.json, receipt.bin, confirmations.bin and registry.bin when committed. Only the R7-C6 profile is supported. Older unconfirmed records cannot be upgraded by manufacturing confirmations. Use bounded, immutable archive inputs and trusted local directories.

The verifier replays CG-WESO and native finality, checks exact bytes, prior links, membership, signatures, registry commitments, receipt confirmations and the retained local head. It reopens the copy and asks exchange(request) for the four signed live replies to the same fresh challenge. The callback must enforce transport timeouts and authenticate peer sessions. Replayed responses and differing candidates fail. Convergence is for the target at verification time only.

Only a successfully returned directory with verified.json is a completed copy. The code never switches a live path. Clean up failed workspaces without touching source data. After an interrupted process quarantine any incomplete copy. Preserve the existing signer, vote locks, peer counters and evidence. A valid copy does not restore missing signer state.

## No recoverable native history

Stop the writer. Compare independently retained high-water marks and any outstanding locks before considering a recovery plan. Do not select the largest advertised height, create a new genesis, assign G7 as a native predecessor or create missing blocks.

Proposed review protocol only. Each of the four historical peers independently reviews the exact same plan bytes including evidence scope, unresolved gaps, known competing heads, lock preservation, intended reconciliation and rollback. Use a new shared 32-byte random session and SHA256 of the plan. Each peer independently recomputes recovery_message against the same G7 public evidence. Only existing local signers can endorse that distinct review message. Never transfer keys. verify_recovery_review checks all four endorsements without issuing a vote, attesting a live endpoint or creating ledger state. A session must be retained independently to distinguish new reviews from old documents. Verification is repeatable. Four endorsements are a proposed safeguard for this exceptional review only. The native block threshold remains three of four.

Missing history remains missing even if the review succeeds. A protocol change or production action requires separate review and explicit authorization. There is no central issuer. Do not enable .151, change the existing port separation, or touch Legacy, miners, wallets or payouts.

## Reproducible isolated tests

    PYTHONPATH=src python -B -m unittest discover -s tests -p test_peer_recovery.py -v

Python 3.12 with requirements-rc1.txt. The test signers and journals are temporary. Tests do not establish production finality.
