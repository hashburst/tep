"""Opt-in peer rounds on an already verified local ledger.

Transport independent. No key loading, remote endpoints, leader or implicit bootstrap.
The host supplies an exclusive durable vote-lock store and a local Ed25519 signer.
"""
from hashlib import sha3_256
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import mainnet_live as live
from .anti_equivocation import VoteLockKey
from .checkpoint import Checkpoint
from .encoding import dumps, loads
from .federation import FinalityVote, verify_qc
from .peer_runtime import G7, TEST_BLOCK, PeerLedger
from .recovery import load_finalized

ACK = b'HB-TEP-PEER-RECEIPT-ACK-v1\x00'


def _verify(members, vote, message):
    key = members.get(vote.validator_id.hex())
    live.require(key is not None, 'foreign validator')
    Ed25519PublicKey.from_public_bytes(key).verify(vote.signature, message)


def _message(trust, parent, cp):
    return ACK + dumps([1, bytes.fromhex(trust.genesis), parent.checkpoint_id(), cp.checkpoint_id()])


def _confirm(trust, message, acknowledgements):
    seen = set()
    for ack in acknowledgements:
        live.require(ack.validator_id not in seen, 'duplicate receipt confirmation')
        _verify(trust.members, ack, message)
        seen.add(ack.validator_id)
    live.require(len(seen) >= trust.threshold, 'receipt quorum unavailable')


class FederatedLedger(PeerLedger):
    """Separate journal, requiring exact receipt confirmations at commit and replay."""

    journal_profile = "peer-receipt-ack-v1"

    def commit(self, prepared, votes, *, registry=None):
        raise ValueError('use PeerRound.finalize with receipt confirmations')

    def _check_extension(self, path, parent, cp):
        raw = live.read_regular(path/'confirmations.bin', 1024, True)
        rows = loads(raw)
        live.require(isinstance(rows, list) and len(rows) <= 4, 'invalid confirmations')
        votes = [FinalityVote(*row) for row in rows]
        _confirm(self.trust, _message(self.trust, parent, cp), votes)


class PeerRound:
    """One local proposal. A change of head invalidates all outstanding operations."""

    def __init__(self, ledger, records=(), registry=None):
        live.require(isinstance(ledger, FederatedLedger), 'peer journal required')
        self.ledger = ledger
        self.registry = registry
        self.records = dumps(records)
        with ledger._mutex:
            self.parent = ledger.anchor
            self.prepared = ledger.prepare(loads(self.records), registry)
            self.members = dict(ledger.trust.members)

    def _checked(self):
        live.require(self.ledger.anchor == self.parent, 'stale round')
        prepared = self.ledger.prepare(loads(self.records), self.registry)
        live.require(prepared.vote_message == self.prepared.vote_message, 'proposal changed')
        return prepared

    def _sign(self, message, identity, locks, sign, *, ack):
        live.require(identity.hex() in self.members, 'foreign validator')
        # Separate lock namespaces. All local signing paths must share these locks.
        scope = self.parent.network_id
        if ack:
            scope = sha3_256(ACK + scope).digest()
        key = VoteLockKey(scope, self.parent.validator_set_version,
                          self.parent.count + 1, identity)
        locks.authorize(key, sha3_256(message).digest())
        vote = FinalityVote(identity, sign(message))
        _verify(self.members, vote, message)
        return vote

    def vote(self, identity, locks, sign):
        with self.ledger._mutex:
            return self._sign(self._checked().vote_message, identity, locks, sign, ack=False)

    def _receipt(self, votes):
        p = self._checked()
        engine = self.ledger.engine
        qc = engine.make_qc(p, votes)
        live.require(verify_qc(qc, engine.validator_set), 'invalid block quorum')
        cp = Checkpoint(qc.network_id, qc.count, p.block.h, p.block.block_id,
                        self.parent.vdf_params_hash, qc.validator_set_version, qc.digest())
        live.require(cp.block_id.hex() != TEST_BLOCK and cp.checkpoint_id().hex() != G7,
                     'historical checkpoint')
        # Different valid three-vote subsets produce different receipt IDs.
        message = _message(self.ledger.trust, self.parent, cp)
        return p, cp, message

    def acknowledge(self, votes, identity, locks, sign):
        """Confirm the exact proposed receipt, not a second native finality vote."""
        with self.ledger._mutex:
            _, _, message = self._receipt(tuple(votes))
            return self._sign(message, identity, locks, sign, ack=True)

    def finalize(self, votes, acknowledgements):
        """A rejoining peer uses the same votes and acknowledgements, without re-signing."""
        with self.ledger._mutex:
            votes = tuple(votes)
            p, cp, message = self._receipt(votes)
            acks = tuple(acknowledgements)
            _confirm(self.ledger.trust, message, acks)
            raw = dumps([[v.validator_id, v.signature] for v in sorted(acks, key=lambda a:a.validator_id)])
            result = self.ledger._commit(p, votes, registry=self.registry, confirmations=raw)
            live.require(result[0] == cp and load_finalized(self.ledger.receipt).checkpoint == cp,
                         'native receipt disagreement')
            return result


class Convergence:
    """Fresh, one-use evidence of a certified quorum reporting one native successor."""

    def __init__(self, ledger, parent):
        self.ledger = ledger
        self.parent = parent
        self._request = live.canonical(ledger.trust.request(parent))
        self.started = time.monotonic()
        self.done = False

    def request(self):
        return live.parse(self._request)

    def verify(self, replies):
        with self.ledger._mutex:
            live.require(not self.done and self.ledger.fd is not None, 'closed verification')
            live.require(0 <= time.monotonic() - self.started < 30, "expired verification")
            trust = self.ledger.trust
            request = self.request()
            replies = tuple(replies)
            live.require(trust.threshold <= len(replies) <= len(trust.members), 'reply quorum required')
            local = self.ledger.anchor
            live.require(local.count == self.parent.count + 1 and
                         load_finalized(self.ledger.receipt).checkpoint == local,
                         'missing local successor')
            raw = live.read_regular(self.ledger.receipt.parent/'candidate.json',live.MAX_MESSAGE,True)
            ids = set()
            for row in replies:
                vid = trust.verify_reply(request, row)
                live.require(vid not in ids and live.canonical(row['candidate']) == raw,
                             'duplicate or divergent reply')
                ids.add(vid)
            live.require(ids <= set(trust.members) and len(ids) >= trust.threshold and
                         trust.candidate(live.parse(raw),self.parent,request) == local,
                         'not converged')
            self.done = True
            return dict(genesis=trust.genesis, predecessor=self.parent.checkpoint_id().hex(),
                        checkpoint=local.checkpoint_id().hex(), count=local.count,
                        validators=sorted(ids), quorum=trust.threshold)
