"""Use peer-signed registry records committed by the local ledger, without a fixed publisher."""
import asyncio
import time

from . import mainnet_live as live
from .encoding import loads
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
    def __init__(self, state, read_payload, engine):
        live.require(state.trust.genesis == G4 and state.trust.initial.checkpoint_id().hex()!=G7
                     and state.trust.initial.block_id.hex()!=TEST_BLOCK, "foreign or historical peer ledger")
        self._engine = engine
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
        self._session = None
        try:
            return super().refresh(endpoints,loopback_test=loopback_test)
        except BaseException:
            self._session = None
            raise

    def admission_preview(self, local_binding):
        """Check this node's own binding. A successful check confers no validator role."""
        cp,_,reg,_,_ = self._current()
        live.require(self.read('/api/nodes')[0]==200, "fresh directory required")
        live.require(binding(reg.by_node_id(local_binding[0]))==local_binding==
                     (self._engine.node_id,self._engine.peer_id,bytes.fromhex(self._engine.crypto.pubkey_hex)),
                     "unbound peer")
        return dict(checkpoint=cp.hex(), binding_verified=True, activation=False, validator=False)
