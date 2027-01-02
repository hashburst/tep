"""One peer's opt-in first empty round on a reopened, recovered journal."""
import secrets
import time
from hashlib import sha256

from . import mainnet_live as live
from .anti_equivocation import PersistentVoteLock
from .encoding import dumps
from .federation import FinalityVote
from .peer_finality import PeerRound, _verify
from .recovery import load_finalized

READY = b'HB-TEP-RESUME-READINESS-v1\x00'


class Resumption:
    """One signer, one retained parent, one challenge. Caller owns exclusive locks."""

    def __init__(self, ledger, retained, identity, lock_path, lock_sha256, sign):
        with ledger._mutex:
            parent = ledger.anchor
            live.require(parent != ledger.trust.initial and
                         retained == (parent.count, parent.checkpoint_id()),
                         'recovered head required')
            live.require(identity.hex() in ledger.trust.members, 'foreign peer')
            raw = live.read_regular(lock_path, 16777216, True)
            live.require(sha256(raw).digest() == lock_sha256 and
                         live.parse(raw).get('locks'), 'missing or changed retained locks')
            self.locks = PersistentVoteLock(lock_path)
            self.lock_hash = lock_sha256
            self.identity, self.sign = identity, sign
            self.round = PeerRound(ledger)
            self.nonce = secrets.token_bytes(32)
            self.started = time.monotonic()
            self.phase = 'ready'

    def _check(self, phase):
        ledger = self.round.ledger
        live.require(self.phase == phase and ledger.fd is not None and
                     ledger.anchor == self.round.parent and
                     load_finalized(ledger.receipt).checkpoint == self.round.parent,
                     'closed or changed round')
        live.require(0 <= time.monotonic() - self.started < 30, 'expired round')
        live.require(self.lock_hash == sha256(live.read_regular(
            self.locks.path, 16777216, True)).digest(), 'changed locks')

    def _message(self, nonce):
        live.require(type(nonce) is bytes and len(nonce) == 32, 'invalid nonce')
        r = self.round
        return READY + dumps([1, bytes.fromhex(r.ledger.trust.genesis),
                              r.ledger.engine.validator_set.digest(),
                              r.parent.checkpoint_id(), r.prepared.vote_message, nonce])

    def answer(self, nonce):
        with self.round.ledger._mutex:
            self._check('ready')
            message = self._message(nonce)
            reply = FinalityVote(self.identity, self.sign(message))
            _verify(self.round.members, reply, message)
            return reply

    def _advance(self, phase, next_phase, operation, *args):
        self._check(phase)
        # A failed signer or write must force a reload from durable state.
        self.phase = 'closed'
        result = operation(*args, self.identity, self.locks, self.sign)
        self.lock_hash = sha256(live.read_regular(self.locks.path, 16777216, True)).digest()
        self.phase = next_phase
        return result

    def vote(self, replies):
        with self.round.ledger._mutex:
            self._check('ready')
            replies = tuple(replies)
            live.require(len(replies) >= self.round.ledger.trust.threshold and
                         len({v.validator_id for v in replies}) == len(replies),
                         'quorum of distinct peers required')
            for reply in replies:
                _verify(self.round.members, reply, self._message(self.nonce))
            return self._advance('ready', 'vote', self.round.vote)

    def acknowledge(self, votes):
        with self.round.ledger._mutex:
            self._check('vote')
            # Order one agreed vote bundle. Distinct subsets still require distinct ACKs.
            votes = sorted(votes, key=lambda v: v.validator_id)
            live.require(len(votes) >= self.round.ledger.trust.threshold and
                         len({v.validator_id for v in votes}) == len(votes),
                         'quorum of distinct votes required for resumption')
            for vote in votes:
                _verify(self.round.members, vote, self.round.prepared.vote_message)
            self.votes = tuple(votes[:self.round.ledger.trust.threshold])
            return self._advance('vote', 'ack', self.round.acknowledge, self.votes)

    def finalize(self, confirmations):
        with self.round.ledger._mutex:
            self._check('ack')
            self.phase = 'closed'
            return self.round.finalize(self.votes, confirmations)
