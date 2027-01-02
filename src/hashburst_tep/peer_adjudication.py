"""Public transcript verification only. No signing, startup or site admission."""
from dataclasses import dataclass
from hashlib import sha256
import secrets
import time

from . import mainnet_live as live, peer_bootstrap as boot, peer_runtime as rt
from .encoding import dumps
from .peer_finality import _verify

CANDIDATE = '872ed624c0b89fabb474200d5ae3b37b5433a241ab30b906d836ea02f89f6c64'
HISTORY = b'HB-TEP-G4-HISTORY-REVIEW-v1\x00'
READBACK = b'HB-TEP-G4-FIRST-READBACK-v1\x00'


def _pin(value):
    live.require(type(value) is bytes and len(value) == 32 and any(value), 'missing pin')
    return value


@dataclass(frozen=True)
class Finding:
    validator: bytes
    history: str
    archive_digest: bytes
    lock_digest: bytes
    governance_digest: bytes
    locks_clear: bool
    rule_accepted: bool

    def message(self, session):
        live.require(self.history in ('UNKNOWN', 'EXISTING', 'NEVER_STARTED') and
                     type(self.locks_clear) is bool and type(self.rule_accepted) is bool,
                     'invalid finding')
        return HISTORY + dumps([1, bytes.fromhex(rt.G4), bytes.fromhex(rt.SET),
            bytes.fromhex(CANDIDATE), _pin(session), _pin(self.validator), self.history.encode(),
            _pin(self.archive_digest), _pin(self.lock_digest), _pin(self.governance_digest),
            int(self.locks_clear), int(self.rule_accepted)])


def adjudicate(raw, session, reports):
    """Check supplied peer-specific signed findings. Even one unresolved history stops."""
    engine, first = boot._prepare(raw)
    live.require(first.block.block_id.hex() == CANDIDATE, 'unreviewed first block')
    members = {v.validator_id.hex():v.public_key for v in engine.validator_set.validators}
    findings = {}
    messages = {}
    for row, signature in reports:
        vid = row.validator
        live.require(vid == signature.validator_id and vid not in findings, 'duplicate or misbound')
        message = row.message(session)
        _verify(members, signature, message)
        findings[vid] = row
        messages[vid] = message
    live.require(len(findings) >= engine.validator_set.threshold(), 'history quorum required')
    rows = tuple(findings.values())
    if any(r.history == 'EXISTING' for r in rows):
        return 'RECOVERY_REQUIRED', None
    if (any(r.history != 'NEVER_STARTED' or not r.locks_clear or not r.rule_accepted
            for r in rows) or len({r.governance_digest for r in rows}) != 1):
        return 'HOLD', None
    return 'REVIEW_QUORUM', sha256(dumps([messages[k] for k in sorted(messages)])).digest()


class FirstReadback:
    """Each peer challenges a quorum after verifying its own C10 transcript."""

    def __init__(self, raw, session, reports, declarations, votes, confirmations):
        decision, review = adjudicate(raw, session, reports)
        live.require(decision == 'REVIEW_QUORUM', decision)
        evidence, receipt = boot.verify_first(raw, session, review, declarations,
                                              votes, confirmations)
        self.engine, _ = boot._prepare(raw)
        self.review = review
        self.checkpoint = receipt[:32]
        self.evidence = sha256(evidence).digest()
        self.receipt = sha256(receipt).digest()
        self.nonce = secrets.token_bytes(32)
        self.started = time.monotonic()
        self.used = False

    def message(self, nonce, ledger):
        with ledger._mutex:
            live.require(ledger.fd is not None and ledger.anchor.count == 1 and
                         ledger.anchor.checkpoint_id() == self.checkpoint and
                         sha256(ledger.evidence).digest() == self.evidence and
                         sha256(live.read_regular(ledger.receipt,4096,True)).digest() == self.receipt,
                         'local readback mismatch')
            return READBACK + dumps([1, self.review, self.checkpoint, self.evidence,
                                     self.receipt, _pin(nonce)])

    def verify(self, ledger, replies):
        live.require(not self.used and 0 <= time.monotonic()-self.started < 30,
                     'closed or expired readback')
        self.used = True
        verified = boot._quorum(self.engine, replies, self.message(self.nonce, ledger))
        return dict(scope='SIGNED_FIRST_READBACK', peers=len(verified), checkpoint=self.checkpoint.hex(),
                    activation=False, admission_151=False)
