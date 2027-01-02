# G4 first receipt signing

Each validator hosts its own FirstSigner in its trusted local process. Use the existing Ed25519 public key and local signing callback. Never place the private key in GitHub, the transport or the coordinator. This library starts no service and makes no decision about whether a production ledger already exists.

The host must exclusively own its retained vote store, including across restart. Use the same durable lock namespace as PeerRound. Never create an empty store to replace missing history. Supply a local guard that rechecks the writer lease, independently reviewed session and exact current Finding. Fail closed on a stale review, lost lock or competing writer.

1. Authenticate G4 and choose a fresh shared session. Exchange history() votes and their signed findings. Preserve every known conflicting finding. Existing history requires recovery.
2. Agree on a review transcript including each participating signer's own finding. Exchange intent(reports). A certified quorum of three suffices for the four-member genesis set.
3. Exchange vote(reports, declarations). Use one agreed ordered vote bundle before confirm(reports, declarations, votes). Reuse locked votes on retries.
4. Verify with peer_bootstrap.verify_first. Persist the exact receipt and evidence under existing host controls. Reopen the local ledger and complete peer_adjudication.FirstReadback before reporting convergence.

This adapter covers first finality only. It does not replace PeerRound, authorize new validators, approve a site profile or write a live registry. The loopback test uses throwaway keys.
