# R7-C10 | Draft G4 first-block verification

> Historical draft. [R7-C12](PEER-QUORUM-R7C12.md) supersedes the four-online requirement with certified quorum.

Only for a network independently demonstrated never to have started. Absence of files, missing receipts, a G7 test checkpoint or agreement by four peers cannot alone establish this fact. Any prior head, unresolved governance change, outstanding vote, conflicting lock, incomplete history or uncertainty requires a halt and continuity review. Keep all existing stores intact. The verifier has no host access, deployment entry point or private signer.

## Proposed first transition

The input is canonical observer-format genesis JSON only. Check both ProductionGenesis.genesis_id and the initial ValidatorSet digest against the G4 pins. No change to network, chain, membership or VDF parameters. Use Genesis.h0 with the numeric suite descriptor 1 used by the native CG-WESO test. For the empty first block use count zero as prior count and the original G4 genesis ID as previous_block_id. The latter mapping is a draft convention requiring protocol review. The block header uses the runtime suite bytes CG-WESO-v1. No count-zero receipt or fabricated historical block is created.

Public G4 candidate computed offline under this convention

    count 1
    block_id 872ed624c0b89fabb474200d5ae3b37b5433a241ab30b906d836ea02f89f6c64

This is an unsigned reproducibility vector. Do not treat it as a finalized checkpoint.

## Public transcript

Each peer must independently pin the same fresh 32-byte session and SHA256 of the reviewed never-started evidence. The review digest is opaque. This verifier cannot establish its contents, freshness or absence of earlier history. Session tracking and immutable evidence retention belong to each host.

1. Recompute intent from genesis, session, review digest and first native vote message. Verify four distinct declarations before returning the proposal.
2. Check all four native votes. Use the first three by binary validator ID for one deterministic native QC, as in C8. The local four-vote collection rule does not change the protocol quorum. Three native votes can already constitute finality, so production signing must never be used for testing.
3. Independently derive the receipt ID and require four distinct confirmations over that ID and the original intent digest. Signatures from another phase are rejected. Native block votes retain their native format and do not bind a session. Retain all vote locks across sessions.
4. verify_first recomputes CG-WESO, runs the native finalizer in temporary storage, reopens the receipt and verifies the observer evidence. Archive the entire transcript separately. Reverification is deliberately repeatable and cannot establish current peer availability or activate a journal.

Production integration would require reviewed protocol approval, independent history evidence, exclusive durable signer locks and atomic retention of the transcript, receipt and high-water marks on every peer. Preserve all signatures after interruptions. Do not clear locks or restart at zero. No production operation is implemented by this verifier.

## Rehearsal

    PYTHONPATH=src python -B -m unittest discover -s tests -p test_peer_finality.py -v

Four disposable localhost processes exchange declarations, votes and confirmations, compare receipt and evidence hashes, reopen the federated journal and prepare height two. The synthetic network is separate from the C6-C9 history exercise.
