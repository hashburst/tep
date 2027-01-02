"""Peer-local G4 finality. No controller, identity generation, signer or daemon startup."""
import fcntl
import os
import stat
import tempfile
from pathlib import Path
from threading import RLock

from . import mainnet_live as live
from .checkpoint import atomic_write
from .encoding import dumps, loads
from .federation import Validator, ValidatorSet
from .ledger_discovery import registry_digest
from .orchestrator import LedgerOrchestrator, PreviousLedgerState
from .recovery import load_finalized
from .registry_persistence import load_registry_bytes
from .vdf import CGWesoV1

G4 = "d92f2415c63da988bd8f721e82b9b82c98bdcbcfdaeb6aa4c2090f22408262e7"
SET = "490f30e6d74e35c5e15c8a0b3b6fa3786f9d420b1a3710d1f33228009bc04712"
G7 = "9111be82f3791c0a4b56f5fb0b27e689cf5c5849dfc2d243970f2cb3cfa2c7db"
TEST_BLOCK = "0037a3cf25f209e0360d302e5147f3050542f6d8f927ea544ff8d94280a88b97"


def local_g4(evidence, evidence_sha256, checkpoint_id, receipt):
    """IDs come from the node's retained ledger, never from an incoming APP message."""
    trust = live.Trust(evidence, (evidence_sha256, G4, checkpoint_id))
    live.require(trust.initial.block_id.hex() != TEST_BLOCK and checkpoint_id != G7,
                 "historical G7 checkpoint")
    live.require(load_finalized(receipt).checkpoint == trust.initial, "local receipt mismatch")
    return trust


def snapshot(raw, network, records, parent, minimum_sequence):
    """The QC commits the record. Any included identity may have authored it."""
    live.require(len(records) == 1, "one directory commitment required")
    fields, rid, protection = records[0]
    from .ledger_discovery import TOPIC
    from .records_v2 import WindowRecordCore
    from .cose_sign1 import verify_sign1_ed25519
    live.require(len(fields) == 8 and fields[0] == 2 and fields[2] == TOPIC, "registry topic")
    core = WindowRecordCore(*fields[1:])
    live.require(core.prior_block_id == parent and core.record_id() == rid
                 and core.sequence > minimum_sequence and registry_digest(network, raw) == core.payload_digest,
                 "registry continuity")
    reg = load_registry_bytes(raw)
    entry = reg.by_identity(core.sender_id)
    live.require(reg.network_id == network and entry is not None, "foreign or unknown author")
    author = entry.binding.statement.identity
    live.require(verify_sign1_ed25519(protection, author.signing_public_key, core.encode()),
                 "registry signature")
    return reg, author, core


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class PeerLedger:
    """Single writer per private journal. Inputs are existing public ledger data and votes.

    The caller retains its own durable head and supplies it on every reopen.
    Never elect a leader or silently substitute an earlier checkpoint on failure.
    """
    journal_profile = None

    def __init__(self, directory, trust, prior_evidence, prior_receipt, *, expected_head):
        self._mutex = RLock()
        self.root = Path(directory)
        meta = self.root.lstat()
        live.require(self.root.resolve() == self.root and stat.S_ISDIR(meta.st_mode)
                     and meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o700,
                     "private absolute directory required")
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._open(trust, prior_evidence, prior_receipt, expected_head)
        except BaseException:
            self.close()
            raise

    def close(self):
        with self._mutex:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None

    def _origin(self, trust, evidence, receipt):
        verified = local_g4(evidence, trust.pins[0], trust.pins[2], receipt)
        vals = tuple(Validator(bytes.fromhex(i), k) for i,k in verified.members.items())
        vs = ValidatorSet(1, vals)
        live.require(len(vals) == 4 and vs.digest().hex() == SET, "unsupported set transition")
        return verified, vs

    def _open(self, trust, evidence, receipt, head):
        self.trust, vs = self._origin(trust, evidence, receipt)
        self.anchor = self.trust.initial
        self.sequence = -1
        self.evidence = evidence
        self.receipt = Path(receipt)
        cfg = live.parse(self.trust.genesis_record)['vdf']
        self.engine = LedgerOrchestrator(network_id=self.anchor.network_id,
            vdf_params_hash=self.anchor.vdf_params_hash, vdf_suite=self.trust.vdf_suite,
            iterations=cfg['iterations'], adapter=CGWesoV1(), validator_set=vs)
        membership = dict(genesis=G4, initial=self.anchor.checkpoint_id().hex(),
            members={i:k.hex() for i,k in self.trust.members.items()}, version=vs.version, set_digest=vs.digest().hex())
        if self.journal_profile is not None:
            membership['journal_profile'] = self.journal_profile
        manifest = live.canonical(membership)
        policy = self.root/'membership.json'
        if not any(self.root.iterdir()):
            live.require(head == self.anchor.checkpoint_id(), "missing history")
            atomic_write(policy,manifest)
        live.require(live.read_regular(policy,8192,True) == manifest, "membership mismatch")
        for path in sorted(self.root.iterdir()):
            if path == policy:
                continue
            live.require(path.name == '%020d' % (self.anchor.count+1) and not path.is_symlink(),
                         "journal gap or incomplete commit")
            cp = load_finalized(path/'receipt.bin').checkpoint
            raw = live.read_regular(path/'candidate.json',live.MAX_MESSAGE,True)
            obj = live.parse(raw)
            live.require(raw == live.canonical(obj) and self.trust.candidate(obj,self.anchor,
                         self.trust.request(self.anchor)) == cp and cp.count == self.anchor.count+1,
                         "invalid retained candidate")
            self._check_extension(path, self.anchor, cp)
            _, records = loads(bytes.fromhex(obj['block']))
            if records:
                payload = live.read_regular(path/'registry.bin',4*1024*1024,True)
                _, _, core = snapshot(payload,cp.network_id,records,self.anchor.block_id,self.sequence)
                self.sequence = core.sequence
            self.anchor, self.receipt, self.evidence = cp, path/'receipt.bin', bytes.fromhex(obj['evidence'])
        live.require(self.anchor.checkpoint_id() == head, "local ledger head mismatch")

    def review_transitions(self, initial, changes, *, ledger_state_digest):
        """Replay the node's retained governance evidence, never change the G4 quorum."""
        from .governance import apply_governance
        live.require(initial.digest() == ledger_state_digest and
                     initial.active_validator_set().digest().hex() == SET, "wrong ledger governance")
        state = initial
        seen = set()
        for proposal, votes in changes:
            digest = proposal.digest()
            live.require(digest not in seen, "proposal replay")
            state = apply_governance(state, proposal, tuple(votes), state.active_validator_set())
            seen.add(digest)
        return dict(version=state.version, state_digest=state.digest().hex(),
                    set_digest=state.active_validator_set().digest().hex(), applied=False)

    def prepare(self, records=(), registry=None):
        with self._mutex:
            live.require(self.fd is not None, "closed journal")
            cp = self.anchor
            live.require(load_finalized(self.receipt).checkpoint == cp, "head changed")
            if records:
                snapshot(registry,cp.network_id,records,cp.block_id,self.sequence)
            else:
                live.require(registry is None, "unexpected registry")
            return self.engine.prepare(PreviousLedgerState(cp.count,cp.h,cp.block_id),records)

    def _check_extension(self, path, parent, cp):
        """A basic journal must not silently downgrade a peer-confirmed journal."""
        live.require(not os.path.lexists(path/'confirmations.bin'), 'peer recovery required')

    def commit(self, prepared, votes, *, registry=None):
        return self._commit(prepared, votes, registry=registry)

    def _commit(self, prepared, votes, *, registry=None, confirmations=None):
        """Recompute CG-WESO locally. A caller cannot inject a different prepared block."""
        with self._mutex:
            p = self.prepare(loads(dumps(prepared.block.records)),registry)
            live.require(p.vote_message == prepared.vote_message, "stale or different proposal")
            votes = tuple(votes)
            qc = self.engine.make_qc(p,votes)
            target = self.root/('%020d' % qc.count)
            live.require(not os.path.lexists(target), "existing finality")
            with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                stage = Path(tmp)
                receipt = stage/'receipt.bin'
                cp = self.engine.finalize(receipt,p,votes).checkpoint
                live.require(load_finalized(receipt).checkpoint == cp, "native readback")
                q = dict(validator_set_version=qc.validator_set_version,
                    validator_set_digest=qc.validator_set_digest.hex(),network_id=qc.network_id.hex(),
                    count=qc.count,block_id=qc.block_id.hex(),
                    votes=[dict(id=v.validator_id.hex(),signature=v.signature.hex())
                           for v in sorted(qc.votes,key=lambda v:v.validator_id)])
                evidence = live.canonical(dict(schema='hb-tep-mainnet-observer-evidence-v1',
                    genesis=live.parse(self.trust.genesis_record),checkpoint=cp.encode().hex(),qc=q))
                candidate = dict(schema=live.CANDIDATE_SCHEMA,evidence=evidence.hex(),
                    parent_checkpoint_id=self.anchor.checkpoint_id().hex(),
                    block=dumps([p.block.header,p.block.records]).hex())
                live.require(self.trust.candidate(candidate,self.anchor,self.trust.request(self.anchor)) == cp,
                             "candidate mismatch")
                raw = live.canonical(candidate)
                live.require(len(raw) <= live.MAX_MESSAGE, "candidate size")
                seq = self.sequence
                if registry is not None:
                    _,_,core = snapshot(registry,cp.network_id,p.block.records,self.anchor.block_id,seq)
                    seq = core.sequence
                    atomic_write(stage/'registry.bin',registry)
                atomic_write(stage/'candidate.json',raw)
                if confirmations is not None:
                    atomic_write(stage/'confirmations.bin',confirmations)
                self._check_extension(stage,self.anchor,cp)
                _sync(stage)
                os.rename(stage,target)
                _sync(self.root)
            prior = self.evidence,self.receipt
            self.anchor,self.evidence,self.receipt,self.sequence = cp,evidence,target/'receipt.bin',seq
            return cp, dict(prior_evidence=prior[0],prior_receipt=prior[1],
                            finalized_receipt=self.receipt,block=p.block,qc=qc)

    def export(self, inputs, destination, *, public_export_authorized=False, registry_review=None):
        """Separate local data disclosure policy from the protocol's finality decision."""
        with self._mutex:
            live.require(self.fd is not None and inputs['finalized_receipt'] == self.receipt,
                         "inactive receipt")
            return live.export_finalized_candidate(self.trust, **inputs, destination=destination,
                public_export_authorized=public_export_authorized,registry_review=registry_review)
