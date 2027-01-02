"""Distributed repair from complementary copies, with independent G4 trust pins."""
from dataclasses import dataclass
from hashlib import sha256
import secrets
import time

from . import mainnet_live as live
from . import peer_runtime as rt
from .encoding import dumps
from .federation import Validator, ValidatorSet
from .peer_finality import _verify
from .peer_recovery import Segment, recover

DOMAIN = b'HB-TEP-G4-REPAIR-RETAINED-HEAD-ONLY-v1\x00'


@dataclass(frozen=True)
class Retained:
    evidence_sha256: str
    anchor_id: str
    receipt_sha256: bytes
    height: int
    head_id: bytes


class Repair:
    """One verifier's challenge. Peers answer from their own retained metadata."""

    def __init__(self, evidence, retained):
        trust = live.Trust(evidence, (retained.evidence_sha256, rt.G4, retained.anchor_id))
        vs = ValidatorSet(1, tuple(Validator(bytes.fromhex(i), k)
                                   for i, k in trust.members.items()))
        cp = trust.initial
        live.require(len(trust.members) == 4 and vs.digest().hex() == rt.SET and
                     cp.validator_set_version == 1, 'wrong G4 set')
        live.require(cp.block_id.hex() != rt.TEST_BLOCK and retained.anchor_id != rt.G7
                     and retained.head_id != bytes.fromhex(rt.G7), 'historical G7')
        live.require(all(type(v) is bytes and len(v) == 32 and any(v)
                         for v in (retained.receipt_sha256, retained.head_id)), 'missing pins')
        live.require(0 < live.uint64(retained.height) - cp.count <= 4096,
                     'invalid repair interval')
        self.pins = retained
        self.evidence = evidence
        self.trust = trust
        self.nonce = secrets.token_bytes(32)
        self.started = time.monotonic()
        self.closed = False

    def message(self, nonce):
        live.require(type(nonce) is bytes and len(nonce) == 32 and any(nonce), 'invalid nonce')
        p = self.pins
        return DOMAIN + dumps([1, bytes.fromhex(self.trust.genesis), bytes.fromhex(rt.SET),
                               bytes.fromhex(p.evidence_sha256), bytes.fromhex(p.anchor_id),
                               p.receipt_sha256, p.height, p.head_id, nonce])

    def restore(self, workspace, *, replies, original_receipt, fragments, exchange):
        """Fragments are (height, Segment) pairs in any order. Never choose a fork."""
        live.require(not self.closed and 0 <= time.monotonic()-self.started < 30,
                     'closed or expired repair')
        self.closed = True
        message = self.message(self.nonce)
        seen = set()
        for reply in replies:
            live.require(reply.validator_id not in seen, 'duplicate peer')
            _verify(self.trust.members, reply, message)
            seen.add(reply.validator_id)
        live.require(len(seen) >= self.trust.threshold, 'matching retained quorum required')
        p = self.pins
        anchor = self.trust.initial
        live.require(type(original_receipt) is bytes and
                     original_receipt == anchor.checkpoint_id() + anchor.encode() and
                     sha256(original_receipt).digest() == p.receipt_sha256,
                     'original anchor receipt required')
        parts = {}
        budget = 128 * 1024 * 1024
        for n, (height, part) in enumerate(fragments):
            live.require(n < 4*(p.height-anchor.count) and
                         anchor.count < live.uint64(height) <= p.height and
                         type(part) is Segment, 'unexpected fragment')
            for raw, limit in ((part.candidate, live.MAX_MESSAGE), (part.receipt, 4096),
                               (part.confirmations, 1024), (part.registry, 4194304)):
                if raw is None and limit == 4194304:
                    continue
                live.require(type(raw) is bytes and 0 < len(raw) <= limit, 'invalid fragment')
                budget -= len(raw)
                live.require(budget >= 0, "repair exceeds byte limit")
            live.require(height not in parts or parts[height] == part, 'conflicting copies')
            parts[height] = part
        live.require(len(parts) == p.height-anchor.count, 'missing segment')
        head = (p.height, p.head_id)
        return recover(workspace, pins=(p.evidence_sha256, p.anchor_id),
                       evidence=self.evidence, original_receipt=original_receipt,
                       segments=(parts[h] for h in sorted(parts)), retained_head=head,
                       target=head, exchange=exchange)
