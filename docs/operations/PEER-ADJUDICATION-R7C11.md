# R7-C11 | G4 history review and first receipt readback

> Historical draft. [R7-C12](PEER-QUORUM-R7C12.md) supersedes the four-online requirement with certified quorum.

Draft public verifier. Production history remains UNKNOWN. No signing service,
automatic initialization, installation, site admission or activation.

## Historical reconciliation

The retained archives matched 33 GitHub Actions artifact digests across runs
41203891469 (G2), 41208744094 (G4), 41235551083 (G7), 41174576714 and
41173328678 (earlier finality exercises). G2 identities, the four G4 bindings
and G7 final reports including the rejoining peer agree on the identities.
G4 binds a genesis. G7 exercises a test checkpoint at count 9001. Neither
establishes that a production ledger never started. G2's candidate promotion
must not silently replace the G4 set. A prior production vote, unresolved
governance change, lost signer lock or incomplete evidence requires a halt.

## Peer-local procedure

Each peer must independently authenticate the same G4 genesis and four keys,
pin a fresh shared 32-byte session from contributions by all four, and review
its protected history, lock continuity and governance records. Preserve the
records locally. Findings contain only digests and decisions. Never treat an
empty directory, missing service or archive search as NEVER_STARTED.

The C10 candidate is pinned for review, including the proposed genesis ID
predecessor convention. That convention has no approval by default.
Finding.message binds each validator ID to the session, genesis, set, candidate,
history classification, archive, locks, governance and rule decision. Each
validator must independently verify the underlying evidence before signing.
Supply four (Finding, FinalityVote) pairs with detached review signatures.
The vote container here carries no native block vote.

* EXISTING on any peer routes to recovery. Reconcile retained heads and use C7/C9.
* UNKNOWN, unresolved locks, divergent governance or a withheld rule decision
  leave the first-block path on HOLD. Missing or invalid signatures fail closed.
* Only four compatible NEVER_STARTED findings yield a C10 review digest.
  REVIEW_UNANIMOUS reports signed claims. It cannot prove the evidence was
  complete, authorize signing or exclude rollback of all copies.

FirstReadback independently replays the C10 declarations, votes and confirmations
against that digest. After reopening height one, each verifier sends its own
random nonce. Each respondent builds message from its own open ledger and the
requester's nonce. Each verifier checks four distinct signed replies within
30 seconds. The one-use challenge binds the first checkpoint and exact receipt
and evidence hashes. A signed report is an attestation, not remote inspection
of disk. Keep full transcripts, session records and durable locks independently.
No automatic retry after a signature. Stop and reconcile on interruption.
A live deployment needs authenticated transport, protected signers and durable
anti-rollback state outside this verifier.

## Site 151 remains separate

Installer v2.2.3 has eleven public release assets. The release does not
automatically contain this draft. See hashburst/node-installer PR 58 at
aa16a2eb46555c4abdee14150f1db14a37ddfbef and its
docs/operations/INSTALLER-v2.2.3-PRODUCTIVE.md. Verify signed distribution
and exact component compatibility before any rollout. Preserve historical
identities, Legacy 1337, UDP 47777, local TCP 47778 and 48009/48029 separation.

Require a fresh finalized directory commitment, site membership and live
presence. An empty first block alone does not register site 151. Require a
local admitted TEP reader on 48009, HB Files with private IPFS on 8091 and
aggregator on 8094, verified HVM connectivity and minimum height, site
profile, backups and rollback. Only the official full-node activation receipt
and subsequent service checks can attest installation. Never substitute
observer-only mode. No miner, wallet or payout changes.

## Rehearsal

    PYTHONPATH=src python -B -m unittest discover -s tests -p test_peer_finality.py -v

Disposable keys and test pins only. No historical validator participated.
