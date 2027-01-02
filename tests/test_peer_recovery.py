"""Isolated recovery with original native files and separate ephemeral signers."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))

import test_peer_runtime as fixture
from hashburst_tep import mainnet_live as live
from hashburst_tep.anti_equivocation import PersistentVoteLock
from hashburst_tep.peer_finality import FederatedLedger, PeerRound
from hashburst_tep.peer_recovery import recover, Segment
from hashburst_tep.checkpoint import atomic_write


class Recovery(unittest.TestCase):
    def setUp(self):
        f=fixture.Runtime()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.ledger.close()
        root=f.root.parent
        self.work=root/'recovery'
        self.work.mkdir(mode=0o700)
        source=root/'source'
        source.mkdir(mode=0o700)
        data=f.f
        trust=data.trust
        old=data.old
        ledger=FederatedLedger(source,trust,data.old_raw,f.prior,expected_head=old.checkpoint_id())
        self.addCleanup(ledger.close)
        owners=[]
        for i,(v,k) in enumerate(zip(data.vs.validators,data.keys)):
            owners.append((v.validator_id,PersistentVoteLock(root/str(i)),k.sign))
        self.owners=owners
        parts=[]
        heads=[]
        for _ in range(2):
            rnd=PeerRound(ledger)
            votes=[rnd.vote(*o) for o in owners[:3]]
            acks=[rnd.acknowledge(votes,*o) for o in owners[1:]]
            cp,_=rnd.finalize(votes,acks)
            heads.append((cp.count,cp.checkpoint_id()))
            parts.append(Segment.read(ledger.receipt.parent))
        publishers=[]
        for i,(v,k) in enumerate(zip(data.vs.validators,data.keys)):
            key=root/('ephemeral-%d'%i)
            atomic_write(key,k.private_bytes_raw())
            publishers.append(live.Publisher(trust,ledger.receipt.parent/'candidate.json',
                ledger.receipt,v.validator_id.hex(),key))
        self.exchange=lambda req:[p.reply(req) for p in publishers]
        self.args=dict(pins=(trust.pins[0],trust.pins[2]),evidence=data.old_raw,
            original_receipt=f.prior.read_bytes(),segments=parts,retained_head=heads[0],
            target=heads[1],exchange=self.exchange)
        self.source=source
        self.original={p:p.read_bytes() for p in source.rglob('*') if p.is_file()}

    def tearDown(self):
        self.assertEqual(self.original,{p:p.read_bytes() for p in self.source.rglob('*') if p.is_file()})

    def reject(self,**change):
        with self.assertRaises((ValueError,TypeError)):
            recover(self.work,**{**self.args,**change})
        self.assertFalse(list(self.work.iterdir()))

    def test_distributed_repair_rejects_gaps_conflicts_and_wrong_scope(self):
        from dataclasses import replace
        from hashlib import sha256
        from hashburst_tep.peer_continuity import Repair, Retained
        from hashburst_tep.federation import FinalityVote
        from cryptography.exceptions import InvalidSignature

        prior=self.args['original_receipt']
        raw=self.args['evidence']
        pins=Retained(*self.args['pins'],sha256(prior).digest(),*self.args['target'])
        a,b=self.args['segments']
        parts=[(9,a),(10,b)]

        def reject(reason, fragments=parts, receipt=prior, take=(0,1,2,3)):
            session=Repair(raw,pins)
            msg=session.message(session.nonce)
            replies=[FinalityVote(self.owners[i][0],self.owners[i][2](msg)) for i in take]
            with self.assertRaisesRegex(ValueError,reason):
                session.restore(self.work,replies=replies,original_receipt=receipt,
                                fragments=fragments,exchange=self.exchange)
            self.assertFalse(list(self.work.iterdir()))

        reject('missing segment',parts[:1])
        reject('conflicting copies',parts+[(9,replace(a,receipt=b.receipt))])
        reject('unexpected fragment',parts+[(11,b)])
        reject('original anchor',receipt=prior[32:])
        reject('duplicate peer',take=(0,1,2,2))
        reject('matching retained quorum',take=(0,1))
        with patch('hashburst_tep.peer_runtime.G7',pins.anchor_id):
            with self.assertRaisesRegex(ValueError,'historical G7'):
                Repair(raw,pins)
        session=Repair(raw,pins)
        other=Repair(raw,replace(pins,head_id=b'X'*32))
        replies=[FinalityVote(i,sign(other.message(session.nonce))) for i,_,sign in self.owners]
        with self.assertRaises(InvalidSignature):
            session.restore(self.work,replies=replies,original_receipt=prior,
                            fragments=parts,exchange=self.exchange)

    def test_exact_native_recovery(self):
        root=recover(self.work,**self.args)
        report=live.parse((root/'verified.json').read_bytes())
        self.assertEqual((len(report['validators']),report['replayed'],report['activation']),(4,2,False))
        for i,part in enumerate(self.args['segments'],9):
            self.assertEqual(Segment.read(root/'journal'/('%020d'%i)),part)

    def test_gap_fork_missing_acks_raw_and_rollback(self):
        from dataclasses import replace
        a,b=self.args['segments']
        self.reject(segments=[b])
        self.reject(segments=[a])
        self.reject(segments=[a,a])
        self.reject(segments=[replace(a,confirmations=b''),b])
        self.reject(segments=[replace(a,receipt=a.receipt[32:]),b])
        self.reject(original_receipt=self.args['original_receipt'][32:])
        self.reject(retained_head=(9,bytes(32)))
        self.reject(target=(8,bytes(32)))

    def test_no_partial_or_replayed_acceptance(self):
        self.reject(exchange=lambda req:self.exchange(req)[:2])
        self.reject(exchange=lambda req:self.exchange(req)[:1]*4)
        self.reject(exchange=lambda req:self.exchange(dict(req,nonce='00'*32)))

    def test_historical_anchor_refused(self):
        with patch('hashburst_tep.peer_runtime.G7',self.args['pins'][1]):
            self.reject()


class Review(unittest.TestCase):
    def test_exact_plan_quorum_and_domain(self):
        from cryptography.exceptions import InvalidSignature
        from hashburst_tep import peer_runtime as rt
        from hashburst_tep.peer_recovery import recovery_message,verify_recovery_review
        f=fixture.fixture.LiveTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        cp,raw=f.evidence(9001,b'H'*32,b'B'*32)
        with patch.multiple(rt,G4=f.trust.genesis,G7=cp.checkpoint_id().hex(),
                            SET=f.vs.digest().hex(),TEST_BLOCK=cp.block_id.hex()):
            args=dict(session=b'N'*32,plan_sha256=b'P'*32)
            msg=recovery_message(raw,**args)
            signatures={v.validator_id.hex():k.sign(msg) for v,k in zip(f.vs.validators,f.keys)}
            result=verify_recovery_review(raw,signatures=signatures,**args)
            self.assertFalse(result['activation'] or result['native_history_recovered'])
            for field in args:
                with self.assertRaises(InvalidSignature):
                    verify_recovery_review(raw,signatures=signatures,**dict(args,**{field:b'X'*32}))
            signatures.popitem()
            self.assertEqual(len(verify_recovery_review(raw,signatures=signatures,**args)["signers"]),3)
            signatures.popitem()
            with self.assertRaises(ValueError):
                verify_recovery_review(raw,signatures=signatures,**args)
