"""Peer-local first-finality operations. No key loading or remote signing API."""
from hashlib import sha3_256

from . import mainnet_live as live, peer_adjudication as review, peer_bootstrap as boot
from .anti_equivocation import VoteLockKey
from .federation import FinalityVote
from .peer_finality import _verify


class FirstSigner:
    """Bind the host's existing key handle, review and exclusive durable vote store.

    The host owns the writer lease, history and rollback protection. The guard
    must recheck the lease and the current local finding before every signature.
    """

    def __init__(self, raw, session, finding, public_key, sign, locks, guard):
        engine, first = boot._prepare(raw)
        live.require(first.block.block_id.hex() == review.CANDIDATE, 'candidate mismatch')
        self.members = {v.validator_id.hex(): v.public_key for v in engine.validator_set.validators}
        self.identity = finding.validator
        live.require(self.members.get(self.identity.hex()) == public_key and
                     type(public_key) is bytes and callable(sign) and callable(guard),
                     'local signer binding')
        finding.message(session)
        self.network = bytes.fromhex(live.parse(raw)['network_id'])
        self.raw, self.session, self.finding = raw, session, finding
        self._sign, self._locks, self._guard = sign, locks, guard

    def _emit(self, message, domain):
        live.require(self._guard(self.session, self.finding) is True, 'writer or finding changed')
        if domain is not None:
            scope = self.network if domain == b'' else sha3_256(domain + self.network).digest()
            key = VoteLockKey(scope, 1, 1, self.identity)
            digest = sha3_256(message).digest()
            self._locks.authorize(key, digest)
            live.require(self._locks.locked_digest(key) == digest, 'missing vote lock')
        vote = FinalityVote(self.identity, self._sign(message))
        _verify(self.members, vote, message)
        return vote

    def history(self):
        return self._emit(self.finding.message(self.session), None)

    def _args(self, reports):
        reports = tuple(reports)
        status, digest = review.adjudicate(self.raw, self.session, reports)
        live.require(status == 'REVIEW_QUORUM', status)
        live.require(any(row == self.finding for row, _ in reports), 'local review missing')
        return self.raw, self.session, digest

    def intent(self, reports):
        return self._emit(boot.intent(*self._args(reports)), boot.INTENT)

    def vote(self, reports, declarations):
        args = self._args(reports)
        msg = boot.proposal(*args, declarations)
        self._require_lock(boot.intent(*args), boot.INTENT)
        return self._emit(msg, b'')

    def _require_lock(self, message, domain):
        scope = self.network if domain == b'' else sha3_256(domain + self.network).digest()
        key = VoteLockKey(scope, 1, 1, self.identity)
        live.require(self._locks.locked_digest(key) == sha3_256(message).digest(), 'local phase missing')

    def confirm(self, reports, declarations, votes):
        args = self._args(reports)
        declarations = tuple(declarations)
        self._require_lock(boot.intent(*args), boot.INTENT)
        self._require_lock(boot.proposal(*args, declarations), b'')
        return self._emit(boot.confirmation(*args, declarations, votes), boot.CONFIRM)
