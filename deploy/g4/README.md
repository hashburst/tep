# G4 local first-finality signer

This is an operator-initiated first round only. It never creates an identity,
classifies missing files as empty history, or starts a listener on an IP port.
CI uses disposable keys. No host configuration or deployment is included in CI.

## Host contract

Use an approved production channel on each participating validator. Keep
the other signing processes for this identity fenced throughout the round.
Do not start a testnet peer. Do not copy a seed into a repository or CI.

* Install the verified src/hashburst_tep package and requirements-rc1.txt
  into a root-managed Python 3.12 environment /opt/hb-g4/venv. Copy the
  canonical genesis.json byte for byte to /opt/hb-g4/genesis.json.
* Use a dedicated unprivileged hb-g4 account. Root owns /etc/hb-g4 and the
  systemd units. LoadCredential targets an existing, expressly designated
  root-private raw Ed25519 seed on that host. For other paths use a root-owned
  unit override that resets LoadCredential before setting the correct source.
  Hardware-backed keys need a separate adapter. Never export one.
* The existing exclusive production lock store is /var/lib/hb-g4/votes.json
  (hb-vote-lock-v1). Its directory is 0700, files 0600 owned by hb-g4.
  Bind the actual store here. Never create an empty substitute.
* Root supplies readable review.json containing session (shared fresh
  32-byte hex), candidate (peer_adjudication.CANDIDATE), expires (Unix
  seconds) and finding. The finding fields match peer_adjudication.Finding,
  bytes encoded as lowercase hex. Each peer independently reviews its
  archive, vote locks and governance. lock_digest is SHA256 of the reviewed
  votes.json. Only establish NEVER_STARTED with positive historical evidence.
  Existing finality requires recovery. Unknown or conflicting history stops.
* The separately retained head at /var/lib/hb-g4/retained.json must be
  provisioned at review with live.canonical(dict(policy=SHA256(review bytes),
  locks=lock_digest)), both hashes lowercase hex. Keep an independent durable
  record outside the rollback domain and compare it on restore. The service
  detects one-sided drift. It cannot detect coordinated whole-volume rollback.
  A crash between lock and head updates stops service. Reconcile against
  durable evidence, never reset either file or blindly refresh pins.
* Verify units on target with systemd-analyze verify and enable only
  hb-g4.socket once approved. Stop the socket and drain instances to
  deactivate. Retain all votes, locks and receipts across software rollback.
  An emitted vote cannot be undone.

## Wire protocol

Root passes a single JSON line up to 32768 bytes to /run/hb-g4.sock.
Every request includes op and session. Collect history responses, then
append reports for intent, declarations for vote, votes for confirm,
confirmations and a fresh random 32-byte nonce for commit. Each field is
the array of previous phase responses. Use the same ordered transcript at
each participant. Freeze a consistent quorum before intent. Retain the
transcript and each response outside the host before advancing. Never
omit a known conflicting finding. Do not switch cohorts mid-round.
The fourth validator can be absent throughout. Retry the same transcript
after interruption, using a fresh readback nonce. Preserve history responses
before intent, as history requires the original vote-store digest.

Independently verify using FirstReadback with its nonce and a locally
replayed ledger within 30 seconds. Only a verified readback quorum proves
first persistence. Subsequent presence, registry finality, admission and
HVM synchronization remain separate from this first round.
