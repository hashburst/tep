"""Draft first-block verifier. No signer, implicit empty-state detection or activation."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from . import mainnet_live as live, peer_runtime as rt
from .checkpoint import Checkpoint
from .encoding import dumps
from .federation import ValidatorSet, Validator, verify_qc
from .genesis import Genesis
from .network_genesis import ProductionGenesis, ConsensusParameters, VDFParameters
from .orchestrator import LedgerOrchestrator, PreviousLedgerState
from .peer_finality import _verify
from .recovery import load_finalized
from .vdf import CGWesoV1

INTENT = b'HB-TEP-G4-NEVER-INITIALIZED-v1\x00'
CONFIRM = b'HB-TEP-G4-FIRST-RECEIPT-v1\x00'


def _prepare(raw):
    g = live.parse(raw, 8192)
    vs = ValidatorSet(1, tuple(Validator(bytes.fromhex(v['id']), bytes.fromhex(v['public_key']))
                               for v in g['validators']))
    live.require(len(vs.validators) == 4 and vs.digest().hex() == rt.SET, 'wrong G4 set')
    vdf = VDFParameters(b'CG-WESO-v1', 1024, 4096)
    genesis = ProductionGenesis(bytes.fromhex(g['network_id']), bytes.fromhex(g['chain_id']),
                                1, vs, ConsensusParameters(2, 3, 30), vdf)
    expected = dict(network_id=genesis.network_id.hex(), chain_id=genesis.chain_id.hex(),
                    protocol_version=1, validator_set_version=1,
                    validators=[dict(id=v.validator_id.hex(), public_key=v.public_key.hex())
                                for v in vs.validators],
                    consensus=dict(numerator=2, denominator=3, max_clock_skew_seconds=30),
                    vdf=dict(suite='CG-WESO-v1', discriminant_bits=1024, iterations=4096))
    live.require(live.canonical(expected) == raw and genesis.genesis_id().hex() == rt.G4,
                 'wrong G4 profile')
    engine = LedgerOrchestrator(network_id=genesis.network_id, vdf_params_hash=vdf.digest(),
        vdf_suite=vdf.suite, iterations=vdf.iterations, adapter=CGWesoV1(), validator_set=vs)
    h0 = Genesis(genesis.network_id, 1, 1, vdf.digest()).h0()
    first = engine.prepare(PreviousLedgerState(0, h0, genesis.genesis_id()), ())
    return engine, first


def _quorum(engine, rows, message):
    members = {v.validator_id.hex(): v.public_key for v in engine.validator_set.validators}
    rows = tuple(rows)
    live.require(len(rows) >= engine.validator_set.threshold() and
                 len({v.validator_id for v in rows}) == len(rows),
                 'quorum of distinct peers required')
    for vote in rows:
        _verify(members, vote, message)
    return tuple(sorted(rows, key=lambda v: v.validator_id))


def intent(raw, session, review_digest):
    live.require(all(type(v) is bytes and len(v) == 32 and any(v)
                     for v in (session, review_digest)), 'missing independent review')
    _, first = _prepare(raw)
    return INTENT + dumps([1, bytes.fromhex(rt.G4), bytes.fromhex(rt.SET),
                          session, review_digest, first.vote_message])


def proposal(raw, session, review_digest, declarations):
    msg = intent(raw, session, review_digest)
    engine, first = _prepare(raw)
    _quorum(engine, declarations, msg)
    return first.vote_message


def _receipt(raw, session, review_digest, declarations, votes):
    msg = intent(raw, session, review_digest)
    engine, first = _prepare(raw)
    _quorum(engine, declarations, msg)
    # Canonical order for a shared vote bundle. Confirmations bind its exact QC.
    selected = _quorum(engine, votes, first.vote_message)[:engine.validator_set.threshold()]
    qc = engine.make_qc(first, selected)
    live.require(verify_qc(qc, engine.validator_set), 'invalid first QC')
    cp = Checkpoint(qc.network_id, 1, first.block.h, qc.block_id,
                    engine.vdf_params_hash, 1, qc.digest())
    ack = CONFIRM + dumps([1, sha256(msg).digest(), cp.checkpoint_id()])
    return engine, first, qc, cp, ack


def confirmation(raw, session, review_digest, declarations, votes):
    return _receipt(raw, session, review_digest, declarations, votes)[-1]


def verify_first(raw, session, review_digest, declarations, votes, confirmations):
    """Replay public evidence in temporary storage. Returns evidence and native bytes."""
    engine, first, qc, cp, ack = _receipt(raw, session, review_digest, declarations, votes)
    _quorum(engine, confirmations, ack)
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'receipt.bin'
        engine.finalize(path, first, qc.votes)
        live.require(load_finalized(path).checkpoint == cp, 'first receipt mismatch')
        receipt = path.read_bytes()
    q = dict(validator_set_version=1, validator_set_digest=qc.validator_set_digest.hex(),
             network_id=qc.network_id.hex(), count=1, block_id=qc.block_id.hex(),
             votes=[dict(id=v.validator_id.hex(), signature=v.signature.hex()) for v in qc.votes])
    evidence = live.canonical(dict(schema='hb-tep-mainnet-observer-evidence-v1',
                              genesis=live.parse(raw), checkpoint=cp.encode().hex(), qc=q))
    trust = live.Trust(evidence, (sha256(evidence).hexdigest(), rt.G4, cp.checkpoint_id().hex()))
    live.require(trust.initial == cp, 'first evidence mismatch')
    return evidence, receipt
