"""Read-only proof of a governance handover and the new set's first empty block."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from . import mainnet_live as live
from .checkpoint import Checkpoint
from .encoding import dumps
from .federation import verify_qc
from .governance import apply_governance
from .orchestrator import LedgerOrchestrator, PreviousLedgerState
from .peer_bootstrap import _quorum
from .recovery import load_finalized
from .vdf import CGWesoV1

HANDOVER = b'HB-TEP-GOVERNANCE-HANDOVER-v1\x00'
ACCEPT = b'HB-TEP-GOVERNANCE-RECEIPT-v1\x00'


def transition(ledger, initial, changes, *, retained_digest):
    """Start at a locally verified head and an independently retained governance pin."""
    with ledger._mutex:
        parent = ledger.anchor
        live.require(ledger.fd is not None and load_finalized(ledger.receipt).checkpoint == parent,
                     'unverified parent')
        old = ledger.engine.validator_set
        live.require(initial.digest() == retained_digest and
                     initial.active_validator_set().digest() == old.digest() and
                     parent.validator_set_version == initial.version, 'stale governance')
        state = initial
        path = []
        for proposal, votes in changes:
            previous = state.active_validator_set()
            state = apply_governance(state, proposal, tuple(votes), previous)
            path.append([proposal.digest(), state.digest(), state.active_validator_set().digest()])
        live.require(path, 'missing governance change')
        current = state.active_validator_set()
        message = HANDOVER + dumps([1, bytes.fromhex(ledger.trust.genesis),
            parent.checkpoint_id(), retained_digest, old.digest(), path])
        return message, current


def successor(ledger, initial, changes, approvals, *, retained_digest):
    with ledger._mutex:
        message, current = transition(ledger, initial, changes, retained_digest=retained_digest)
        _quorum(ledger.engine, approvals, message)
        p = ledger.anchor
        engine = LedgerOrchestrator(network_id=p.network_id, vdf_params_hash=p.vdf_params_hash,
            vdf_suite=ledger.engine.vdf_suite, iterations=ledger.engine.iterations,
            adapter=CGWesoV1(), validator_set=current)
        block = engine.prepare(PreviousLedgerState(p.count,p.h,p.block_id), ())
        return message, engine, block


def receipt_message(message, engine, block, votes):
    qc = engine.make_qc(block, tuple(votes))
    live.require(verify_qc(qc, engine.validator_set), 'new validator quorum required')
    cp = Checkpoint(qc.network_id, qc.count, block.block.h, qc.block_id,
                    engine.vdf_params_hash, qc.validator_set_version, qc.digest())
    return ACCEPT + dumps([1, sha256(message).digest(), cp.checkpoint_id()]), cp


def verify_turnover(ledger, initial, changes, approvals, votes, confirmations, *, retained_digest):
    """Recompute every stage. Do not select or replace a running journal."""
    with ledger._mutex:
        message, engine, block = successor(ledger, initial, changes, approvals,
                                           retained_digest=retained_digest)
        votes = tuple(votes)
        ack, cp = receipt_message(message, engine, block, votes)
        _quorum(engine, confirmations, ack)
        with TemporaryDirectory() as root:
            path = Path(root)/'receipt.bin'
            engine.finalize(path,block,votes)
            live.require(load_finalized(path).checkpoint == cp, 'receipt mismatch')
        return dict(version=engine.validator_set.version, quorum=engine.validator_set.threshold(),
                    validators=len(engine.validator_set.validators), checkpoint=cp.checkpoint_id().hex(),
                    applied=False)
