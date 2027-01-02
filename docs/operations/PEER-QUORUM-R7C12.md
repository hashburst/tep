# R7-C12 | Dynamic peers and certified validator quorum

This draft supersedes the all-online requirements in C6 through C11.
The historical G4 genesis and public key commitments stay immutable.
An address, server name or transport contact is never a privileged voter.
No retired master, central issuer or permanently online coordinator is needed.

## Connection and membership

A stakeholder can leave at any time. Presence expires independently of voting.
A returning peer proves its binding against the fresh ledger. Directory admission
does not assign a validator role. A validator going offline affects availability
only. A permanent change requires the signed governance sequence. Never compute
the denominator from reachable endpoints, heartbeat counts or local peer lists.

Quorum is floor(2N/3)+1 for the certified set. G4 starts with N=4. Any three
can make progress. Two cannot finalize, even during a partition. Fresh replies,
review attestations, repair, resume, bootstrap and readback use the same threshold.
The profile still checks the exact G4 genesis and initial identities. A known
conflict, a reported prior ledger or unknown history must still be reconciled.
Missing responses are not proof of an empty ledger. A quorum transcript cannot
establish completeness of external evidence. Never omit known contrary reports.

Participants must share one exact ordered vote bundle before locking the receipt.
Different valid subsets may generate different receipt IDs. Ordering removes
arrival-order differences only. A split certificate can stall. Retain all locks
and reconcile outstanding signatures, never sign competing receipts to retry.

## Certified turnover

peer_turnover verifies a proposed handover against a retained governance digest
and reopened parent. Each step uses its preceding set's quorum. The outgoing set
also certifies the exact parent and full transition path. The incoming set must
certify its own first empty native successor and confirm the exact receipt.
Recompute CG-WESO and reopen the temporary receipt. Approval of a handover
requires exclusive durable locks against competing paths and old-set successors.
This proof verifier signs nothing and does not install an epoch. Existing v1
observer and journal readers still require the G4 set. Persisting and replaying
certified epochs in those readers remains necessary before a live rotation.

## CI scope

    PYTHONPATH=src python -B -m unittest discover -s tests -p 'test_peer*.py' -v

Disposable peers 1, 2 and 3 bootstrap without peer 0. A separate exercise
rejects a 2+2 split, catches up a returning peer, then repairs and resumes with
peers 0, 1 and 2 after peer 3 leaves. Turnover tests suspend an unavailable
validator and activate an already enrolled replacement without the departing
key. No real host, production vote, release, installer or journal is changed.
The site 151 full-node prerequisites in C11 remain separate from consensus.
