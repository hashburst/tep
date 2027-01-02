"""Reopen a certified validator change from an independently retained parent."""
from hashlib import sha256
from pathlib import Path
import tempfile

from . import mainnet_live as live, peer_runtime as rt, peer_turnover as turn
from .checkpoint import atomic_write, decode_checkpoint
from .encoding import dumps, loads
from .federation import FinalityVote, QuorumCertificate, verify_qc
from .governance import GovernanceProposal, apply_governance
from .peer_finality import FederatedLedger


def _rows(votes):
    return [[v.validator_id,v.signature] for v in votes]


def _votes(rows):
    return tuple(FinalityVote(*v) for v in rows)


def certificate(changes, approvals, votes, confirmations):
    return dumps([1,[[p.values(),_rows(rows)] for p,rows in changes],
                  _rows(approvals),_rows(votes),_rows(confirmations)])


def _evidence(genesis, cp, qc):
    return live.canonical(dict(schema='hb-tep-mainnet-observer-evidence-v1',
        genesis=live.parse(genesis),checkpoint=cp.encode().hex(),
        qc=dict(validator_set_version=qc.validator_set_version,
                validator_set_digest=qc.validator_set_digest.hex(),network_id=qc.network_id.hex(),
                count=qc.count,block_id=qc.block_id.hex(),
                votes=[dict(id=v.validator_id.hex(),signature=v.signature.hex())
                       for v in sorted(qc.votes,key=lambda v:v.validator_id)])))


class _Trust(live.Trust):
    def __init__(self, previous, current, cp, raw):
        self.genesis_record = previous.genesis_record
        self.genesis, self.network = previous.genesis, previous.network
        self.vdf_suite = previous.vdf_suite
        self.current, self.initial = current, cp
        self.members = {v.validator_id.hex():v.public_key for v in current.ordered()}
        self.threshold = current.threshold()
        self.pins = (sha256(raw).hexdigest(),self.genesis,cp.checkpoint_id().hex())
        self.evidence(raw,self.pins[2],self.pins[0])

    def evidence(self, raw, expected_id=None, expected_sha=None):
        obj = live.parse(raw,live.MAX_EVIDENCE)
        cp = decode_checkpoint(live.hex_blob(obj['checkpoint'],2048))
        votes = tuple(FinalityVote(live._hex(v['id'],32),live._hex(v['signature'],64))
                      for v in obj['qc']['votes'])
        qc = QuorumCertificate(self.current.version,self.current.digest(),
                               cp.network_id,cp.count,cp.block_id,votes)
        live.require(cp.network_id.hex()==self.network and cp.count>=self.initial.count and
                     cp.validator_set_version==self.current.version and
                     cp.vdf_params_hash==self.initial.vdf_params_hash and
                     cp.block_id.hex()!=rt.TEST_BLOCK and cp.checkpoint_id().hex()!=rt.G7 and
                     (expected_id is None or cp.checkpoint_id().hex()==expected_id) and
                     (expected_sha is None or sha256(raw).hexdigest()==expected_sha) and
                     raw==_evidence(self.genesis_record,cp,qc) and
                     qc.digest()==cp.quorum_certificate_digest and verify_qc(qc,self.current),
                     'invalid epoch evidence')
        return cp


def _replay(parent, state, pin, raw):
    live.require(0<len(raw)<=live.MAX_MESSAGE,'invalid certificate length')
    version, changes, approvals, votes, confirmations = loads(raw)
    chain = [(GovernanceProposal(*p[1:]),_votes(v)) for p,v in changes]
    a,v,c = map(_votes,(approvals,votes,confirmations))
    live.require(version==1 and raw==certificate(chain,a,v,c),'noncanonical certificate')
    args = (parent,state,chain,a)
    msg,engine,block = turn.successor(*args,retained_digest=pin)
    _,cp = turn.receipt_message(msg,engine,block,v)
    proof = turn.verify_turnover(*args,v,c,retained_digest=pin)
    live.require(cp.checkpoint_id().hex()==proof['checkpoint'],'turnover mismatch')
    for proposal, signatures in chain:
        state = apply_governance(state,proposal,signatures,state.active_validator_set())
    data = _evidence(parent.trust.genesis_record,cp,engine.make_qc(block,v))
    return _Trust(parent.trust,state.active_validator_set(),cp,data),state,data


class EpochLedger(FederatedLedger):
    """Separate journal for each handover. Never mutate the previous generation."""
    journal_profile = 'peer-certified-epoch-v1'

    def __init__(self, directory, parent, state, *, retained_digest, expected_head):
        base = Path(directory)
        with parent._mutex:
            live.require(base.resolve()==base,'physical epoch directory required')
            raw = live.read_regular(base/'transition.bin',live.MAX_MESSAGE,True)
            trust,self.governance,data = _replay(parent,state,retained_digest,raw)
            live.require(live.read_regular(base/'evidence.json',live.MAX_EVIDENCE,True)==data,
                         'changed epoch evidence')
            super().__init__(base/'journal',trust,data,base/'receipt.bin',expected_head=expected_head)

    def _origin(self, trust, evidence, receipt):
        live.require(isinstance(trust,_Trust) and
                     live.read_regular(receipt,4096,True)==trust.initial.checkpoint_id()+trust.initial.encode(),
                     'epoch receipt mismatch')
        return trust,trust.current


def stage(parent, state, raw, *, retained_digest):
    """Create a sibling generation. Caller retains the external head pin and writer lock."""
    with parent._mutex:
        trust,_,data = _replay(parent,state,retained_digest,raw)
        base = Path(tempfile.mkdtemp(prefix='epoch-',dir=parent.root.parent))
        cp = trust.initial
        atomic_write(base/'transition.bin',raw)
        atomic_write(base/'evidence.json',data)
        atomic_write(base/'receipt.bin',cp.checkpoint_id()+cp.encode())
        (base/'journal').mkdir(mode=0o700)
        rt._sync(base)
        rt._sync(base.parent)
        return base,cp.checkpoint_id()
