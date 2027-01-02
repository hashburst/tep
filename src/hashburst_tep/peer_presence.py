"""Use peer-signed registry records committed by the local ledger, without a fixed publisher."""
import asyncio
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import time

from . import mainnet_live as live
from .encoding import loads, dumps
from .ledger_discovery import LiveDirectory, TOPIC, TTL
from .ledger_discovery_broker import RegistryRelay, peer_reply
from .ledger_discovery_host import Broker
from .legacy_v22_adapter import LegacyAuthenticatedEndpoint
from .peer_runtime import G4, G7, TEST_BLOCK, snapshot


def binding(entry):
    live.require(entry is not None, "unknown ledger peer")
    old = entry.binding.statement.legacy
    return old.node_id, old.peer_id, old.x25519_public_key


class LocalBroker(Broker):
    """Same registry and challenge codec in the local process."""
    def __init__(self, relay):
        self.exchange = relay.handle


class PeerDirectory(LiveDirectory):
    """Use after initial ledger synchronization. No automatic registration or votes."""
    def __init__(self, state, read_payload, engine, *, local_sign=None):
        live.require(state.trust.genesis == G4 and state.trust.initial.checkpoint_id().hex()!=G7
                     and state.trust.initial.block_id.hex()!=TEST_BLOCK, "foreign or historical peer ledger")
        self._engine = engine
        self._local_sign = local_sign
        self._registry = None
        self._payload = read_payload
        self._session = None
        relay = RegistryRelay(state.anchor.network_id, self._read, self._exchange)
        client = LocalBroker(relay)
        self._initialize(state, 'peer-ledger-v1', client.registry, client.challenge)

    def _current(self):
        session = self._session
        live.require(session and session[0] == self.state.anchor.checkpoint_id()
                     and 0 <= time.monotonic() - session[1] < TTL, "stale peer ledger")
        return session

    def _select(self):
        sequence = -1
        chosen = None
        for receipt in self.state.record['history']:
            header, records = loads(bytes.fromhex(receipt['candidate']['block']))
            for record in records:
                fields = record[0]
                if not isinstance(fields,list) or len(fields)<3 or fields[2]!=TOPIC:
                    continue
                live.require(len(fields)==8 and len(records)==1, "ambiguous directory")
                payload = self._payload(fields[7])
                registry, _, core = snapshot(payload,self.state.anchor.network_id,records,header[3],sequence)
                sequence = core.sequence
                chosen = (registry,core,payload)
        live.require(chosen is not None, "missing ledger commitment")
        self._session = (self.state.anchor.checkpoint_id(),time.monotonic(),*chosen)
        return chosen[1]

    def _read(self, digest):
        _,_,_,core,raw = self._current()
        live.require(digest==core.payload_digest,"stale commitment")
        return raw

    async def _exchange(self, address, request):
        cp,_,reg,_,_ = self._current()
        target = binding(reg.by_address(address))
        if target[0] == self._engine.node_id:
            return None
        try:
            source, endpoint, reply = await asyncio.to_thread(self._engine.presence_exchange,target,request)
        except TimeoutError:
            return None
        live.require(source == target and self._current()[0] == cp, "foreign APP session")
        return LegacyAuthenticatedEndpoint(*source,*endpoint,True),reply

    def responder(self, local_identity, signed_reach, sign):
        """Install explicitly as engine.presence_handler. Keys stay at their peer."""
        def answer(source, request):
            cp,_,reg,_,_ = self._current()
            live.require(binding(reg.by_node_id(source[0])) == source, "unknown requester")
            local = binding(reg.by_identity(local_identity.identity_id()))
            live.require(local==(self._engine.node_id,self._engine.peer_id,
                                  bytes.fromhex(self._engine.crypto.pubkey_hex)), "local binding")
            return peer_reply(request,cp,local_identity,signed_reach(),sign)
        return answer

    def refresh(self, endpoints, *, loopback_test=False):
        self._session = self._registry = None
        observed = int(time.time())
        try:
            view = super().refresh(endpoints,loopback_test=loopback_test)
            cp,start,reg,_,_ = self._current()
            confirmed = {peer['address'] for peer in view['peers']}
            if self._local_sign is not None:
                engine = self._engine
                entry = reg.by_node_id(engine.node_id)
                live.require(engine.app_ready and binding(entry)==(engine.node_id,engine.peer_id,
                             bytes.fromhex(engine.crypto.pubkey_hex)), 'local APP binding required')
                msg = b'HB-TEP-LOCAL-PRESENCE-v1\x00' + dumps([cp,entry.address,secrets.token_bytes(32)])
                key = entry.binding.statement.identity.signing_public_key
                Ed25519PublicKey.from_public_bytes(key).verify(self._local_sign(msg),msg)
                confirmed.add(entry.address.hex())
            rows = [dict(address=k.hex(),confirmed=k.hex() in confirmed) for k in sorted(reg._by_address)]
            trust = self.state.trust
            data = dict(dns_source=view['dns_source'],network_id=reg.network_id.hex(),
                genesis_id=trust.genesis,epoch_anchor=trust.pins[2],epoch_evidence_sha256=trust.pins[0],
                checkpoint_id=cp.hex(),finalized_count=view['finalized_count'],
                validator_set_version=self.state.anchor.validator_set_version,
                observed_at=observed,expires_at=observed+TTL,registered=len(rows),
                confirmed=len(confirmed),members=rows)
            private = data.copy()
            if self._local_sign is not None:
                private['local_address'] = entry.address.hex()
                message = b'HB-TEP-SITE-REGISTRY-v1\x00' + live.canonical(private)
                signature = self._local_sign(message)
                Ed25519PublicKey.from_public_bytes(key).verify(signature,message)
                private['local_signature'] = signature.hex()
            self._registry = (cp,start,data,private)
            return view
        except BaseException:
            self._session = self._snapshot = self._registry = None
            raise

    def read(self, path):
        if path not in ('/v1/tep/registry','/api/hashburst/tep/registry'):
            return super().read(path)
        snap = self._registry
        if snap:
            cp,start,data,private = snap
            if (self.state.anchor.checkpoint_id()==cp and 0 <= time.monotonic()-start < TTL
                    and data['observed_at'] <= time.time() < data['expires_at']):
                return 200,live.canonical(private if path == "/v1/tep/registry" else data)
        return 503,b'{"error":"fresh_ledger_required"}'

    def admission_preview(self, local_binding):
        """Check this node's own binding. A successful check confers no validator role."""
        cp,_,reg,_,_ = self._current()
        live.require(self.read('/api/nodes')[0]==200, "fresh directory required")
        live.require(binding(reg.by_node_id(local_binding[0]))==local_binding==
                     (self._engine.node_id,self._engine.peer_id,bytes.fromhex(self._engine.crypto.pubkey_hex)),
                     "unbound peer")
        return dict(checkpoint=cp.hex(), binding_verified=True, activation=False, validator=False)
