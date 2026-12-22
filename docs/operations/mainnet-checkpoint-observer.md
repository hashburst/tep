# TEP mainnet checkpoint observer host process

This incremental host process is separate from the historical v2.2 transport and
from the v0.4 testnet peer. It uses the canonical v1.0 production genesis,
validator sets, Ed25519 quorum verification and checkpoint encoding. It is
read-only with respect to the network. It does not enroll, vote, forward packets,
synchronize a live ledger, or serve DNS. It must not be used to claim mainnet
federation or Full Node operational acceptance.

## Trust input

An authorized operator supplies public evidence and three independently admitted
pins: the SHA256 of the precise evidence JSON bytes, the canonical genesis ID,
and the canonical checkpoint ID. Obtain these from authenticated federation
release/recovery evidence, not from an unverified download or the JSON itself.
Never export validator or controller private keys, credentials or user data.

The evidence envelope uses schema `hb-tep-mainnet-observer-evidence-v1` with these
strict fields:

- `genesis`: network_id, chain_id, protocol_version, validator_set_version,
  validators (id and public_key), consensus (numerator, denominator,
  max_clock_skew_seconds), vdf (suite, discriminant_bits, iterations).
- `checkpoint`: lower-case hex of the canonical Checkpoint.encode() bytes.
- `qc`: validator_set_version, validator_set_digest, network_id, count, block_id,
  votes (id and signature).

IDs/digests and keys are 32-byte lower-case hex, and signatures 64-byte hex.
Only the initial validator set explicitly bound by the genesis and the existing
strict two-thirds quorum profile are currently supported. Later validator sets
require verified governance transition evidence; they fail closed here.
The checkpoint ID pin is necessary because the QC signs the block ID and not
every checkpoint field. The observer doesn't independently replay the chain.

## Host consumption

Run as a dedicated non-root service account with a new private (0700) state
directory and read-only evidence. The runtime package and state directory must
be separate; do not point to an existing fleet validator state or legacy TEP
data. From the verified source/runtime environment:

```sh
PYTHONPATH=src python3 -m hashburst_tep.mainnet_observer \
  --evidence /path/to/authorized-public-evidence.json \
  --evidence-sha256 "$EXPECTED_EVIDENCE_SHA256" \
  --genesis-id "$EXPECTED_GENESIS_ID" \
  --checkpoint-id "$EXPECTED_CHECKPOINT_ID" \
  --state-dir /path/to/private-observer-state \
  --port 18771
```

The service binds only to 127.0.0.1. GET /health revalidates the pins, the
persistent receipt and the quorum; it returns HTTP 503 after tampering or
loss of evidence. A successful response explicitly shows network_connected=false,
validator_active=false, live_federation_verified=false.
Stop via the supervisor and restart with the same evidence and state to
verify stability. The process refuses concurrent writers, symlink evidence
and altered receipts. Its receipt is an immutable admission checkpoint rather
than an automatically updated chain; changing pins requires explicit migration.
There is no network activation, no automatic package publication and no
substitution for the existing deployed transport.

## Tests

`PYTHONPATH=src python -m unittest discover -s tests -p test_mainnet_observer.py -v`

The tests use generated lab keys and independently pinned synthetic evidence.
They verify real process lifecycle and negative cryptographic cases, not
mainnet peer admission or live federation.

## Distribution candidate

The separate candidate name is `1.0.1-mainnet-observer`; this is not a
published release or a live-federation claim. It does not replace the
`v1.0.0-mainnet` tag or its assets. The candidate workflow builds twice
from the exact SHA, checks byte reproducibility, validates the manifest,
SBOM and internal provenance, and uploads a non-deploying artifact. The
SPDX timestamp is the source commit time for reproducibility. The push
workflow also creates GitHub OIDC build and SBOM attestations.

Before any release publication or installer admission, independently
verify the bundle's GitHub attestation (repository, workflow and source
commit), SHA256, internal bindings and approved source SHA. The internal
verifier is not a substitute for signature or provenance attestation
verification. Rebuilding on the merged main SHA and validating its CI
and attestation are required. No workflow in this increment creates a tag,
publishes a release, connects to a federation or activates a service.
