"""Non-activating recovery of a previously committed peer journal."""
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import mainnet_live as live
from . import peer_runtime as runtime
from .checkpoint import atomic_write
from .encoding import loads
from .federation import FinalityVote
from .peer_finality import Convergence, FederatedLedger, PeerRound


@dataclass(frozen=True)
class Segment:
    candidate: bytes
    receipt: bytes
    confirmations: bytes
    registry: bytes | None = None

    @classmethod
    def read(cls, directory):
        path = Path(directory)
        live.require(path.resolve() == path and path.is_dir(), 'physical directory required')
        def read(name, limit):
            return live.read_regular(path/name, limit, True)
        registry = read('registry.bin', 4194304) if os.path.lexists(path/'registry.bin') else None
        return cls(read('candidate.json', live.MAX_MESSAGE), read('receipt.bin', 4096),
                   read('confirmations.bin', 1024), registry)


def _replay(ledger, part):
    obj = live.parse(part.candidate)
    live.require(live.canonical(obj) == part.candidate, 'noncanonical archive')
    parent = ledger.anchor
    cp = ledger.trust.candidate(obj, parent, ledger.trust.request(parent))
    live.require(cp.count == parent.count + 1 and
                 part.receipt == cp.checkpoint_id() + cp.encode(), 'native successor required')
    records = loads(bytes.fromhex(obj['block']))[1]
    proposal = PeerRound(ledger, records, part.registry)
    q = live.parse(bytes.fromhex(obj['evidence']))['qc']
    votes = [FinalityVote(bytes.fromhex(r['id']),bytes.fromhex(r['signature'])) for r in q['votes']]
    live.require(type(part.confirmations) is bytes and 0 < len(part.confirmations) <= 1024,
                 'bounded confirmations required')
    acks = [FinalityVote(*fields) for fields in loads(part.confirmations)]
    actual, _ = proposal.finalize(votes, acks)
    live.require(actual == cp and Segment.read(ledger.receipt.parent) == part,
                 'native replay differs from archived bytes')
    return parent


def recover(workspace, *, pins, evidence, original_receipt, segments, retained_head,
            target, exchange):
    """Return a separate validated copy. Never replace or switch a running ledger.

    pins = (evidence SHA256, checkpoint ID) from retained local metadata.
    retained_head and target are (height, binary checkpoint ID) pairs.
    exchange(request) obtains independent signed replies from a quorum of certified peers.
    """
    base = Path(workspace)
    meta = base.lstat()
    live.require(base.resolve() == base and stat.S_ISDIR(meta.st_mode)
                 and meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o700,
                 'private recovery workspace required')
    low, known = retained_head
    high, expected = target
    live.require(live.uint64(high) >= live.uint64(low) and
                 all(type(v) is bytes and len(v)==32 for v in (known,expected)), 'invalid heads')
    live.require(type(original_receipt) is bytes and 32 < len(original_receipt) <= 4096,
                 'original native anchor required')
    root = Path(tempfile.mkdtemp(prefix='recovery-',dir=base))
    try:
        prior = root/'prior.bin'
        atomic_write(prior,original_receipt)
        trust = runtime.local_g4(evidence,pins[0],pins[1],prior)
        initial = trust.initial
        live.require(initial.count <= low and initial.count < high, 'missing local prefix')
        if initial.count == low:
            live.require(initial.checkpoint_id() == known, 'local fork')
        atomic_write(root/'evidence.json',evidence)
        journal = root/'journal'
        journal.mkdir(mode=0o700)
        def open_at(head):
            return FederatedLedger(journal,trust,evidence,prior,expected_head=head)
        ledger = open_at(initial.checkpoint_id())
        try:
            for part in segments:
                live.require(ledger.anchor.count < high, 'unexpected extra segment')
                parent = _replay(ledger,part)
                if ledger.anchor.count == low:
                    live.require(ledger.anchor.checkpoint_id() == known, 'local fork')
            live.require(ledger.anchor.count == high and ledger.anchor.checkpoint_id() == expected,
                         'truncated or divergent recovery')
        finally:
            ledger.close()
        ledger = open_at(expected)
        try:
            challenge = Convergence(ledger,parent)
            request = challenge.request()
            replies = tuple(exchange(request))
            report = challenge.verify(replies)
            atomic_write(root/'convergence.json',live.canonical(dict(request=request,replies=replies)))
        finally:
            ledger.close()
        report.update(scope='RECOVERED_COPY_ONLY',activation=False,
                      anchor=initial.checkpoint_id().hex(),replayed=high-initial.count)
        atomic_write(root/'verified.json',live.canonical(report))
        runtime._sync(base)
        return root
    except BaseException:
        shutil.rmtree(root)
        raise


def recovery_message(evidence, *, session, plan_sha256):
    """Review-only request for the historical peers. Never a vote or a receipt."""
    from hashlib import sha256
    from .encoding import dumps
    from .federation import Validator, ValidatorSet
    live.require(all(type(x) is bytes and len(x)==32 and any(x)
                     for x in (session,plan_sha256)), 'unique session and exact plan required')
    trust = live.Trust(evidence,(sha256(evidence).hexdigest(),runtime.G4,runtime.G7))
    vs = ValidatorSet(1,tuple(Validator(bytes.fromhex(i),k) for i,k in trust.members.items()))
    cp = trust.initial
    live.require(len(trust.members)==4 and vs.digest().hex()==runtime.SET and
                 cp.count==9001 and cp.block_id.hex()==runtime.TEST_BLOCK,'not historical G7')
    return b'HB-TEP-RECOVERY-REVIEW-ONLY-v1\x00' + dumps([
        1, bytes.fromhex(runtime.G4), vs.digest(), cp.checkpoint_id(),
        sha256(evidence).digest(), session, plan_sha256])


def verify_recovery_review(evidence, *, session, plan_sha256, signatures):
    """Verify independent quorum endorsements of a plan. Rechecking is read-only."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    message = recovery_message(evidence,session=session,plan_sha256=plan_sha256)
    members = live.parse(evidence)['genesis']['validators']
    keys = {v['id']:bytes.fromhex(v['public_key']) for v in members}
    live.require(type(signatures) is dict and set(signatures)<=set(keys) and
                 len(signatures)>=2*len(keys)//3+1,'review quorum required')
    for vid,signature in signatures.items():
        Ed25519PublicKey.from_public_bytes(keys[vid]).verify(signature,message)
    return dict(scope='PLAN_REVIEW_ONLY',signers=sorted(signatures),native_history_recovered=False,
                activation=False,session=session.hex(),plan_sha256=plan_sha256.hex())
