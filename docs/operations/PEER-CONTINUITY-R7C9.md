# R7-C9 | Distributed recovery under the original G4 membership

> Historical draft. [R7-C12](PEER-QUORUM-R7C12.md) supersedes the four-online requirement with certified quorum.

Draft library and isolated UDP test. No production transport, credential access, service changes or automatic activation.

## Recovery rule

A missing local segment may be obtained from another replica. A segment missing everywhere stays missing. The genesis identifies the network and validator set. It cannot determine a later ledger state. A unanimous statement about a checkpoint cannot replace native finalization. G7 and plan review signatures remain excluded. There is no issuer, voting proxy, automatic head selection or reset path.

Each peer independently supplies Retained from previously protected local metadata. Supply the original evidence SHA256 and anchor checkpoint ID as lowercase hex, the SHA256 of the entire original native receipt as bytes, and the last retained count and binary checkpoint ID. Never derive pins from the offered fragments. Retain the original governance and exclusive signing state separately. Halt for unreviewed changes to membership or disagreement about pins.

Construct Repair(evidence, retained) locally. Exchange fresh nonces. Each peer recomputes message(remote_nonce) from its own pins before any local endorsement in this distinct domain. Use authenticated, bounded channels and local signers. Return four FinalityVote containers carrying these detached attestations. They are invalid as native votes. The challenge is single-use with a 30 second admission window. The caller must enforce transport deadlines.

Provide restore with a private absolute workspace, replies, the original receipt bytes, an iterable of (height, Segment) pairs from the replicas, and the C7 fresh exchange callback. Bound input before decoding. Up to 4096 heights, four times the interval in supplied rows and 128 MiB of fragment payload including duplicates are accepted. Exact duplicates collapse. Divergent copies stop recovery even if one is valid. The local C7 verifier checks every native transition and confirmation, reopens and requires independent current responses from all four peers. No fragment supplier is trusted for correctness.

Keep the successful copy and its verified.json separate from active storage. Preserve the four signed challenges and local audit material under the host's retention policy. The application must archive these independently. The return value establishes recovery only. C8 additionally requires the preserved exclusive lock state and a fresh round. For finality require the next native QC, exact receipt confirmations, durable reopen and fresh convergence at all four peers. Never discard signed heights or reset locks on failure. Quarantine partial copies and preserve sources.

## Test

    PYTHONPATH=src python -B -m unittest discover -s tests -p 'test_peer*.py' -v

Four disposable localhost processes exchange complementary fragments of two synthetic heights. Each receives duplicate copies, independently verifies the same head and resumes on a private journal. The test substitutes temporary pins and keys. No historical private keys are required or used.
