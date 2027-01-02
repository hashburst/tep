# Runtime handover and live membership

A direct APP exchange needs two peers. A forwarding peer does not receive voting
rights. A peer can verify CG-WESO locally. A finalized checkpoint additionally
requires a certified quorum, initially three distinct validators out of four.
An enrolled replacement can take over without a signature from the retiring
validator if the prior quorum remains available. Network reachability never
changes voting weight.

## Staging and restart

Use peer_epoch.certificate with the ordered governance changes, approvals
binding the retained parent and exact path, new-set native votes and confirmations.
With the old journal exclusively held, call stage with the locally retained
governance digest. Reopen EpochLedger with the previous verified ledger,
governance state, retained digest and externally retained expected head.
Each reopen checks the certificate, replays the native boundary block and checks
the new journal with the incoming keys. Keep each parent generation available.
The old observer cannot verify a new epoch in isolation.

The application owns the exclusive writer lease across generations, vote locks,
atomic active-generation pointer and anti-rollback head pins. Stop the old
writer before issuing any new votes. Never select a journal by directory name
or highest advertised count. On interruption retain both copies and reconcile
signed heights before resuming. No generation becomes active on import.

## Directory

Start a separate live.State directory for each verified trust generation.
A new registry commitment must follow the transition. Until one is finalized,
the reader has no public membership to report. Supply the actual APP identity,
local signing callback and authenticated reachability handler. Refresh inside
the 30-second validity window. Only the local Installer receives the signed
site view at /v1/tep/registry. Expose only /api/hashburst/tep/registry through
the HTTPS gateway with caching disabled. Never proxy the private route.
No selector here switches services, publishes addresses or starts mining.
