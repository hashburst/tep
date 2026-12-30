"""Private, read-only bridge between the TEP application and the directory.

The host supplies the authenticated application session and a content-addressed
ledger payload reader. No outbound socket is opened from a claimed IP. The
directory independently verifies the ledger proof and both peer signatures.
"""
import asyncio
import contextlib
import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import threading

from . import mainnet_live as live
from .discovery import SignedReachability
from .identity import PeerIdentity
from .ledger_discovery import MAX_REGISTRY, challenge_message, registry_digest
from .legacy_v22_adapter import LegacyAuthenticatedEndpoint, LegacyV22ReachabilityAdapter
from .registry_persistence import load_registry_bytes

SCHEMA = "hb-tep-presence-request-v1"
MAX_FRAME = MAX_REGISTRY * 3


def peer_reply(request, checkpoint, identity, reach, sign):
    """Call inside an authenticated peer. Use its own finalized checkpoint and reach.

    sign is a peer-local identity signer. Never sign a requester-supplied endpoint.
    The peer application checks requester authorization before dispatch.
    """
    live._keys(request, "schema network_id address checkpoint nonce")
    live.require(request["schema"] == SCHEMA and isinstance(identity, PeerIdentity)
                 and isinstance(reach, SignedReachability), "invalid presence context")
    network = live._hex(request["network_id"], 32)
    nonce = live._hex(request["nonce"], 32)
    live.require(live._hex(request["checkpoint"], 32) == checkpoint, "foreign checkpoint")
    live.require(live._hex(request["address"], 32) == identity.ledger_address(network),
                 "wrong target")
    s = reach.statement
    live.require(s.identity_id == identity.identity_id() and s.network_id == network,
                 "foreign statement")
    proof = sign(challenge_message(checkpoint, nonce, reach))
    live.require(len(proof) == len(reach.signature) == 64, "invalid response size")
    return dict(network_id=network.hex(), identity_id=s.identity_id.hex(), sequence=s.sequence,
                host=s.host, port=s.port, reach_signature=reach.signature.hex(), proof=proof.hex())


class RegistryRelay:
    """One local observer per private socket. A new fetch expires the last request.

    payload(digest) -> canonical bytes from the ledger payload service.
    await exchange(address, request) -> (authenticated event, reply) or None.
    Route via existing authenticated APP sessions only. Implementations must
    cooperate with cancellation and must never use legacy heartbeat discovery.
    """
    def __init__(self, network, payload, exchange):
        live.require(type(network) is bytes and len(network) == 32, "network required")
        self.network = network
        self.payload = payload
        self.exchange = exchange
        self._selected = None

    def handle(self, request):
        selected, self._selected = self._selected, None
        if request.get("op") == "registry":
            live._keys(request, "op digest")
            digest = live._hex(request["digest"], 32)
            raw = self.payload(digest)
            live.require(registry_digest(self.network, raw) == digest, "wrong ledger payload")
            registry = load_registry_bytes(raw)
            live.require(registry.network_id == self.network, "wrong registry network")
            self._selected = registry
            return dict(registry_cbor=raw.hex())

        live._keys(request, "op checkpoint nonce addresses")
        live.require(request["op"] == "presence" and selected is not None, "registry required")
        live._hex(request["checkpoint"], 32)
        live._hex(request["nonce"], 32)
        addresses = sorted(selected._by_address)
        live.require(request["addresses"] == [a.hex() for a in addresses],
                     "membership differs from snapshot")
        return dict(replies=asyncio.run(self._collect(selected, addresses, request)))

    async def _collect(self, registry, addresses, request):
        adapter = LegacyV22ReachabilityAdapter(registry)
        pending = iter(addresses)
        results = {}

        async def worker():
            for addr in pending:
                q = dict(schema=SCHEMA, network_id=self.network.hex(), address=addr.hex(),
                         checkpoint=request["checkpoint"], nonce=request["nonce"])
                try:
                    value = await asyncio.wait_for(self.exchange(addr, q), timeout=1.5)
                except (TimeoutError, asyncio.TimeoutError):
                    continue
                if value is None:
                    continue
                event, row = value
                live.require(isinstance(event, LegacyAuthenticatedEndpoint)
                             and event.authenticated is True, "authenticated APP reply required")
                iid, host, port = adapter.resolve_authenticated_event(event)
                live._keys(row, "network_id identity_id sequence host port reach_signature proof")
                live.require(registry.by_identity(iid).address == addr
                             and iid == live._hex(row["identity_id"], 32)
                             and self.network == live._hex(row["network_id"], 32)
                             and (host, port) == (row["host"], row["port"]), "reply binding")
                results[addr] = dict(row)

        # Limit concurrent work independently of membership. Do not truncate
        # large sets or report unqueried peers as offline if the cycle overruns.
        await asyncio.wait_for(asyncio.gather(*(worker() for _ in range(min(32, len(addresses))))),
                               timeout=3.0)
        return [results[a] for a in sorted(results)]


def private_parent(path):
    path = Path(path)
    live.require(path.is_absolute() and path.resolve() == path, "absolute socket path required")
    info = path.parent.lstat()
    live.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o700, "owner-only parent required")
    return path


def same_user(sock):
    if hasattr(socket, "SO_PEERCRED"):
        size = struct.calcsize("3i")
        _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
        live.require(uid == os.geteuid(), "wrong local peer")


@contextlib.contextmanager
def serve(path, relay):
    """Expose a bounded Unix service in an existing owner-only directory."""
    path = private_parent(path)
    live.require(not os.path.lexists(path), "socket path occupied")

    class Handler(socketserver.StreamRequestHandler):
        timeout = 4

        def handle(self):
            try:
                same_user(self.connection)
                line = self.rfile.readline(MAX_FRAME + 1)
                live.require(line.endswith(b"\n"), "truncated request")
                response = live.canonical(relay.handle(live.parse(line, MAX_FRAME)))
                live.require(len(response) < MAX_FRAME, "oversize response")
            except Exception:
                response = b'{"error":"unavailable"}'
            with contextlib.suppress(OSError):
                self.wfile.write(response + b"\n")

    with socketserver.UnixStreamServer(str(path), Handler) as server:
        original = path.lstat()
        try:
            path.chmod(0o600)
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join()
        finally:
            if os.path.lexists(path) and os.path.samestat(path.lstat(), original):
                path.unlink()
