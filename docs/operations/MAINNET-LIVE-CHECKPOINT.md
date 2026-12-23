# TEP live checkpoint following — candidate

The existing v1.0.1-mainnet-observer release remains unchanged. It verifies
one independently pinned historical checkpoint. This increment introduces a
separate, networked, read-only checkpoint follower. It uses the existing
canonical genesis, checkpoint, block and QC primitives. It does not expose
testnet endpoints, issue enrollment certificates, cast votes, run consensus,
transfer value or activate production services.

## Trust and wire protocol

Use the independently verified genesis and starting checkpoint evidence and
its three existing pins. The operator provides an explicit map of validator IDs
to HTTPS endpoints on the admitted network. The public keys are derived only
from the pinned genesis; an endpoint cannot provide a new trusted validator.
This initial-set implementation refuses any validator-set transition. A
production operator must independently verify that this set has not been
superseded; certified governance transition replay is a subsequent increment.

The request has schema `hb-tep-live-checkpoint-request-v1` and contains the
network ID, genesis ID, current checkpoint ID, count and a fresh random 32-byte
nonce. Each publisher responds on `POST /v1/live-checkpoint` with its validator
ID, the candidate and an Ed25519 signature over the domain-separated canonical
CBOR message binding all request fields and the entire candidate digest.

A candidate (`hb-tep-live-finalized-v1`) contains the prior checkpoint ID,
canonical public evidence bytes (hex) and the canonical block bytes (hex) for a
transition. The publisher reads its configured local candidate and verifies the
checkpoint against the local canonical finality receipt (checkpoint ID plus
encoded checkpoint, as emitted by the existing finalizer). It does not accept
a remote proposal, vote or checkpoint write. A publisher cannot start with a
key not matching a pinned validator ID; the existing key is read locally only.

The follower does not trust endpoint-supplied identity: it checks each signature against the pinned key, rejects replay/foreign
genesis/duplicate validators and requires strict >2/3 identical attestations.
The existing canonical QC verifier authenticates the block ID; the additional
fresh attestations bind the full checkpoint, including fields not directly
signed by that QC. The next block must be contiguous and reproduce its
canonical block ID, previous hash/ID, output hash and body root. Full PoH/VDF
re-execution is not implemented by this follower.

## Operation

The module runs with `python -m hashburst_tep.mainnet_live`. Supply the
baseline evidence and three pins before the subcommand. Use `serve --help` or
`follow --help` for their required arguments. `serve` binds to loopback only;
an operator-controlled TLS terminator is required on an authorized validator
host. Never expose the legacy testnet service as a mainnet validator. Keep
validator keys and local finality files private. No key is created or copied.

`follow` requires `--network-enable`, an explicitly reviewed endpoint map,
and a separate private state directory. Use HTTPS with valid certificates;
the loopback test option accepts only local HTTP endpoints. `--interval`
enables a persistent polling loop; without it one poll exits nonzero on HOLD.
The bounded, atomic checkpoint journal re-verifies every accepted advance on
restart. A partition or failure to obtain a unique quorum does not alter it.
A journal on a restored old filesystem cannot independently detect that
storage rollback; review recovery and current governance before production.
The journal has a bounded history and needs a reviewed compaction procedure
before that boundary is reached.

## Acceptance

The network tests use four synthetic Ed25519 validators and actual loopback
HTTP servers, including partition, replay, invalid proof, mismatched finalized
receipt and same-head restart tests. These are software-contract tests only.
`fresh_checkpoint_quorum_verified` is scoped to the pinned initial set;
`live_federation_verified=false`, `validator_active=false` and
`production_activation=false` remain explicit. Actual authorized validator
publishers, governed current membership, TLS endpoints, operational finalizer integration,
network/partition evidence, deployment and HVM-connected acceptance must
precede any promotion. No production service is enabled by this change.

## Native finalizer export bridge

`export_finalized_candidate` in `mainnet_live` accepts a native `AcceptedBlock`,
`QuorumCertificate`, prior public evidence, and two native finalizer receipt
files (checkpoint ID plus canonical checkpoint bytes). It independently checks
the signed QC, pinned genesis, predecessor receipt, block linkage and current
receipt, then writes a checkpoint-addressed, owner-only candidate atomically
without overwriting an existing candidate or altering native finality. Exact
retries are idempotent. Explicit public-export authorization is required.

This increment exports **empty-record blocks only**; a nonempty ledger record
may contain protected material and is rejected pending a reviewed public-data
contract. The finalizer-to-publisher bridge is exercised using the native
`finalize_verified_block` and synthetic accepted block/QC inputs. It does not
run VDF evaluation, authorize validator deployment, or prove live federation.
Production wiring of the approved export hook and candidate selection against
actual continuously finalized blocks remains an operational acceptance gate.
