"""Candidate ledger-backed directory. No peer list is accepted from a local file.

Only the canonical checkpoint follower owns the finality journal. This module
uses a new, explicit application record and a fresh peer-signed presence proof.
It does not grant consensus rights or edit the frozen v2.2 transport.
"""
from __future__ import annotations

import ipaddress
import secrets
import threading
import time
from hashlib import sha3_256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import mainnet_live as live
from .checkpoint import atomic_write
from .cose_sign1 import verify_sign1_ed25519
from .discovery import ReachabilityTable, SignedReachability
from .encoding import dumps, loads
from .records_v2 import WindowRecordCore
from .identity import PeerIdentity
from .registry_persistence import load_registry_bytes

TOPIC = sha3_256(b"HB-TEP-ACTIVE-REGISTRY-v1").digest()
DOMAIN = b"HB-TEP-PRESENCE-v1\x00"
TTL = 30
MAX_REGISTRY = 4 * 1024 * 1024


def registry_digest(network, raw):
    """Digest carried by an authorized WindowRecordCore addressed to TOPIC."""
    live.require(type(raw) is bytes and 0 < len(raw) <= MAX_REGISTRY, "registry size")
    return sha3_256(dumps([TOPIC, network, raw])).digest()


def challenge_message(checkpoint_id, nonce, reach):
    """Envelope for a new challenge. Legacy heartbeat timestamps cannot satisfy it."""
    live.require(len(checkpoint_id) == len(nonce) == 32, "invalid challenge")
    return DOMAIN + dumps([checkpoint_id, nonce, reach.statement.values(), reach.signature])


def _commitment(state, publisher):
    """Read only contiguous transitions already authenticated by mainnet_live.State."""
    selected = None
    for receipt in state.record["history"]:
        header, records = loads(bytes.fromhex(receipt["candidate"]["block"]))
        matches = []
        for fields, rid, protection in records:
            if not isinstance(fields, list) or len(fields) < 3 or fields[2] != TOPIC:
                continue
            if fields[1] != publisher.identity_id():
                continue
            live.require(len(fields) == 8 and fields[0] == 2, "record version")
            core = WindowRecordCore(*fields[1:])
            live.require(core.prior_block_id == header[3] and rid == core.record_id()
                         and verify_sign1_ed25519(protection, publisher.signing_public_key, core.encode()),
                         "invalid registry record")
            live.require(selected is None or core.sequence > selected.sequence,
                         "non-increasing registry version")
            matches.append(core)
        live.require(len(matches) <= 1, "conflicting registry commitments")
        if matches:
            selected = matches[0]
    live.require(selected is not None, "no finalized registry after pinned checkpoint")
    return selected


def check_export_review(review, candidate_bytes, checkpoint):
    """Validate an explicit export review. No automatic selection of a publisher.

    The caller must receive the digest and publisher from an independent
    authorized reviewer. This function confers no authority on a peer.
    """
    from hashlib import sha256
    live.require(type(review) is dict and set(review) == {
        "candidate_sha256", "publisher", "registry_bytes"
    }, "invalid registry export review")
    digest, publisher, snapshot = (review["candidate_sha256"], review["publisher"],
                                    review["registry_bytes"])
    live.require(type(digest) is str and digest == sha256(candidate_bytes).hexdigest(),
                 "candidate not approved for export")
    live.require(type(publisher) is PeerIdentity and any(publisher.signing_public_key)
                 and any(publisher.transport_public_key), "reviewed publisher required")
    candidate = live.parse(candidate_bytes, live.MAX_MESSAGE)
    header, records = loads(bytes.fromhex(candidate["block"]))
    live.require(len(records) == 1, "exactly one public registry commitment required")
    fields, rid, protection = records[0]
    live.require(type(fields) is list and len(fields) == 8 and
                 fields[:3] == [2, publisher.identity_id(), TOPIC], "unexpected registry sender or topic")
    core = WindowRecordCore(*fields[1:])
    live.require(core.prior_block_id == header[3] and rid == core.record_id()
                 and verify_sign1_ed25519(protection, publisher.signing_public_key, core.encode()),
                 "invalid registry commitment")
    live.require(registry_digest(checkpoint.network_id, snapshot) == core.payload_digest,
                 "uncommitted registry payload")
    live.require(load_registry_bytes(snapshot).network_id == checkpoint.network_id, "foreign registry")


class LiveDirectory:
    """Feed from enrolled operators only. One writer, immutable replies, no static fallback.

    read_snapshot(digest) returns canonical registry bytes from a ledger payload
    service. challenge(checkpoint, nonce, addresses) is an authenticated fan-out
    transport returning (SignedReachability, Ed25519 signature) pairs. No network
    requests are made to mutable IPs supplied by candidate peers.
    """

    def __init__(self, state, publisher, read_snapshot, challenge):
        live.require(isinstance(state, live.State), "canonical follower required")
        live.require(isinstance(publisher, PeerIdentity) and any(publisher.signing_public_key),
                     "independent registry authority required")
        self.publisher = publisher
        self._initialize(state, publisher.identity_id().hex(), read_snapshot, challenge)

    def _select(self):
        return _commitment(self.state, self.publisher)

    def _initialize(self, state, scope, read_snapshot, challenge):
        live.require(isinstance(state, live.State), "canonical follower required")
        self.state = state
        self.read_snapshot = read_snapshot
        self.challenge = challenge
        self._lock = threading.Lock()
        self._snapshot = None
        self._path = state.directory / "discovery-sequences.json"
        self._origin = [state.trust.genesis, scope]
        self._sequences = {}
        if self._path.exists() or self._path.is_symlink():
            raw = live.read_regular(self._path, MAX_REGISTRY, True)
            obj = live.parse(raw, MAX_REGISTRY)
            live.require(live.canonical(obj) == raw and obj["origin"] == self._origin
                         and type(obj["sequences"]) is dict, "sequence state mismatch")
            for key, value in obj["sequences"].items():
                live._hex(key, 32)
                live.uint64(value)
            self._sequences = obj["sequences"]

    def refresh(self, endpoints, *, loopback_test=False):
        with self._lock:
            self._snapshot = None
            start = time.monotonic()
            result = self.state.poll(endpoints, loopback_test=loopback_test)
            live.require(result["fresh_checkpoint_quorum_verified"], "checkpoint unavailable")
            cp = self.state.anchor
            core = self._select()
            raw = self.read_snapshot(core.payload_digest)
            live.require(registry_digest(cp.network_id, raw) == core.payload_digest,
                         "uncommitted registry payload")
            registry = load_registry_bytes(raw)
            live.require(registry.network_id == cp.network_id, "foreign registry")
            table = ReachabilityTable(registry)
            addresses = tuple(sorted(registry._by_address))
            wire = set()
            keys = set()
            for address in addresses:
                legacy = registry.by_address(address).binding.statement.legacy
                locator = legacy.wire_node_field()
                live.require(legacy.node_id.isascii() and legacy.node_id.isprintable()
                             and legacy.node_id == legacy.node_id.strip()
                             and legacy.peer_id.isprintable() and legacy.peer_id == legacy.peer_id.strip()
                             and locator not in wire and legacy.x25519_public_key not in keys,
                             "ambiguous transport identity")
                wire.add(locator)
                keys.add(legacy.x25519_public_key)

            nonce = secrets.token_bytes(32)
            anchor = cp.checkpoint_id()
            rows = {}
            high = self._sequences.copy()
            for reach, proof in self.challenge(anchor, nonce, addresses):
                live.require(isinstance(reach, SignedReachability), "signed reachability required")
                s = reach.statement
                e = registry.by_identity(s.identity_id)
                live.require(e is not None and e.address not in rows, "unknown or duplicate identity")
                live.require(s.sequence > high.get(s.identity_id.hex(), -1), "replayed endpoint")
                endpoint = table.update(reach)
                ip = ipaddress.ip_address(endpoint.host)
                live.require(ip.is_global and not ip.is_multicast and not ip.is_loopback
                             and '%' not in endpoint.host and endpoint.port >= 1024,
                             "public transport endpoint required")
                identity = e.binding.statement.identity
                key = Ed25519PublicKey.from_public_bytes(identity.signing_public_key)
                key.verify(proof, challenge_message(anchor, nonce, reach))
                legacy = e.binding.statement.legacy
                rows[e.address] = dict(id=legacy.node_id, peer_id=legacy.peer_id,
                    pubkey=legacy.x25519_public_key.hex(), ip=endpoint.host, port=endpoint.port,
                    address=e.address.hex())
                high[s.identity_id.hex()] = s.sequence

            live.require(0 <= time.monotonic() - start < TTL, "presence challenge expired")
            seq = live.canonical(dict(origin=self._origin, sequences=high))
            live.require(len(seq) <= MAX_REGISTRY, "sequence journal full")
            atomic_write(self._path, seq)
            self._sequences = high
            records = [rows[k] for k in sorted(rows)]
            view = dict(dns_source="tep_ledger_test" if loopback_test else "tep_ledger_live",
                        checkpoint_id=anchor.hex(), finalized_count=cp.count,
                        registry_version=core.sequence, registered=len(addresses), peers=records)
            self._snapshot = (start, live.canonical(view), live.canonical([
                dict(node_id=p["id"], peer_id=p["peer_id"], tep_pubkey=p["pubkey"],
                     external_ip=p["ip"], tep_port=p["port"]) for p in records]))
            return view

    def read(self, path):
        if path not in ("/api/tep/peers", "/api/nodes"):
            return 404, b'{}'
        snapshot = self._snapshot
        if snapshot is None or not 0 <= time.monotonic() - snapshot[0] < TTL:
            return 503, b'{"error":"fresh_ledger_required"}'
        return 200, snapshot[1 if path == "/api/tep/peers" else 2]

    def __call__(self, environ, start_response):
        """Loopback WSGI adapter. Mount on a separate shadow listener first."""
        if environ.get("REMOTE_ADDR") not in ("127.0.0.1", "::1"):
            code, body = 403, b'{}'
        elif environ.get("REQUEST_METHOD") != "GET":
            code, body = 405, b'{}'
        else:
            code, body = self.read(environ["PATH_INFO"])
        from http import HTTPStatus
        start_response(f"{code} {HTTPStatus(code).phrase}", [
            ("Content-Type", "application/json"), ("Cache-Control", "no-store"),
            ("Content-Length", str(len(body)))])
        return [body]
