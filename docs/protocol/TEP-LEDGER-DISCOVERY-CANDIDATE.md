# TEP ledger-backed discovery candidate

This is a proposed integration requiring a governed publisher, an authenticated ledger payload service and a presence broker. The design has only been exercised on an isolated federation. No production checkpoint, validator enrollment, address assignment or signing authority is included. The frozen v2.2 source and the HVM network remain unchanged.

## Directory membership

A network-scoped ledger address is derived from the canonical signing and transport identity. An operator must first enroll that identity under its own network policy. A signed binding alone cannot grant membership. A separate, governance-pinned registry publisher commits an active set into an ordinary protected v2 window record. Its sender is the publisher's canonical identity ID, its recipient is the application topic defined by `ledger_discovery.TOPIC`, its prior block ID is the preceding block, and its payload digest is `registry_digest(network_id, registry_bytes(registry))`. The publisher signs the record core with the existing COSE profile. A new approved snapshot replaces the entire previous membership. Publisher policy must enforce enrollment, signed rotations and revocations. No voting power is derived from a directory entry.

The observer polls the canonical live checkpoint follower and reuses its pinned genesis, authenticated journal, fresh validator challenges, continuity and quorum checks. It accepts a commitment only from a contiguous finalized transition after the pin. An old registry file, a non-finalized blob or a QC unrelated to the record cannot populate this view. The current follower supports only the initial validator set and a bounded journal. Plan compaction and approved anchor renewal before exhausting it.

## Presence

Each cycle sends a new nonce and checkpoint ID to the broker over its private socket. A registered peer must provide a native signed reachability statement and sign `challenge_message(checkpoint_id, nonce, signed_reachability)` with its canonical identity signing key. The endpoint sequence must advance. High-water marks survive restarts. A reply proves that an enrolled key responded through the broker, with a signed endpoint claim. It does not prove direct UDP reachability, relay routing, or voting participation. An absent response excludes that peer from the present set. Invalid replies invalidate the refresh. Last-seen values and legacy heartbeats are never inputs.

## Shadow integration

Use a dedicated non-root account, a new private state directory and independently approved config digest. The JSON configuration contains `evidence_sha256`, `genesis_id`, `checkpoint_id`, `publisher_signing`, `publisher_transport` as canonical hex strings, plus `validators` as a map from validator IDs to authenticated HTTPS live-checkpoint endpoints. These are finality trust inputs, never the returned peer table. Keep the config pin separate from the config. Run from an isolated checkout with its verified dependencies.

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_ledger_discovery.py
PYTHONPATH=src python3 -B -m hashburst_tep.ledger_discovery_host \
  --config "$CONFIG" --config-sha256 "$APPROVED_SHA256" --evidence "$EVIDENCE" \
  --state "$PRIVATE_STATE" --broker "$PRIVATE_SOCKET"
```

The broker API is one JSON line per Unix socket connection. The `registry` operation takes the digest and returns canonical CBOR as `registry_cbor` hex. The `presence` operation takes checkpoint, nonce and addresses in hex. It returns a replies array with network_id, identity_id, sequence, host, port, reach_signature and proof. The proposed relay and peer adapter are implemented in `ledger_discovery_broker`. Production integration still requires an approved producer and authenticated APP sessions. Never send private keys to the observer.

The loopback-only reader on port 48009 returns `/api/tep/peers` with provenance and `/api/nodes` in compatibility format. The polling interval is ten seconds. A failed or expired refresh produces HTTP 503. The two compatibility endpoints can be read at different instants. Use the single provenance-bearing view for a new native consumer. Never infer freshness from the legacy `blockchain` label. Do not repoint the running v2.2 daemon to this candidate. Its historical behavior allows prior coordinates, static fallback and unauthenticated heartbeat insertion. Production cutover requires a consumer that uses a single verified snapshot, rejects fallback and handles revocation, expired leases, self-exclusion and operator rollback. Test restart, churn and loss of quorum in isolation first.

## Connecting the TEP application

The application supplies two capabilities to the embedded relay. `payload(digest)` looks up the exact bytes by the confirmed record digest. The asynchronous `exchange(address, request)` dispatches over the authenticated TEP application transport and yields either no response or an authenticated endpoint event and a reply. The event must come from the verified transport context, never from fields asserted by the responding peer. A missing transport or a failed payload read makes the directory unavailable.

```python
from hashburst_tep.ledger_discovery_broker import RegistryRelay, serve

relay = RegistryRelay(network_id, payload, exchange)
with serve(socket_path, relay):
    run_application()
```

The relay and the observer use the same dedicated unprivileged user, a private directory with mode 0700 and a Unix socket with mode 0600. The socket accepts only lookups and challenges. It cannot change membership. An existing socket path is preserved. The relay holds the selected registry in memory for one challenge. The supplied payload must match the network and digest. A challenge covers exactly the sorted addresses of that registry. There is no configured list of peers. Concurrency is limited to 32 simultaneous requests. If the cycle exceeds three seconds the refresh fails, even when some responses arrived.

On the responding side the authenticated application invokes `peer_reply(request, checkpoint, identity, reach, sign)` with its local finalized checkpoint ID, own identity, a new signed reachability statement and the peer-local signing callback. The application must authorize the requester, persist a monotonically increasing sequence and enforce its own rate limit. Requests for a foreign network, address or checkpoint fail. Endpoints must match the authenticated event. Deployments using relays or address translation need an approved mapping before using this direct-endpoint profile.

The test suite uses real local sockets and test validator HTTP servers. It simulates the authenticated APP event and payload provider. It exercises membership changes, offline peers, invalid proof, absence of the relay, wrong digest, and endpoint mismatch. This does not certify a production deployment.
