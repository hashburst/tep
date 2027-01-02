"""Private temporary journals, synthetic signers, real CG-WESO and loopback HTTP."""
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from hashlib import sha256
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_mainnet_live as fixture
from hashburst_tep import mainnet_live as live, peer_runtime as rt, peer_presence as pp
from hashburst_tep.federation import FinalityVote
from hashburst_tep.recovery import persist_finalized
from hashburst_tep.identity import PeerIdentity, LegacyBinding
from hashburst_tep.identity_binding import SignedBinding, BindingStatement
from hashburst_tep.registry import IdentityRegistry
from hashburst_tep.registry_persistence import registry_bytes
from hashburst_tep.records_v2 import WindowRecordCore, ledger_record
from hashburst_tep.cose_sign1 import sign1_ed25519
from hashburst_tep.ledger_discovery import TOPIC, registry_digest
from hashburst_tep.discovery import ReachabilityStatement, SignedReachability
from hashburst_tep.ledger_discovery_broker import peer_reply


class Runtime(unittest.TestCase):
    def setUp(self):
        stack=self.stack=ExitStack()
        self.addCleanup(stack.close)
        f=self.f=fixture.LiveTests()
        f.setUp()
        stack.callback(f.doCleanups)
        self.root=f.root.resolve()/'journal'
        self.root.mkdir(mode=0o700)
        self.prior=f.root/'prior.bin'
        persist_finalized(self.prior,f.old)
        self.net=f.genesis.network_id
        for module in (rt,pp):
            stack.enter_context(patch.object(module,'G4',f.trust.genesis))
        stack.enter_context(patch.object(rt,'SET',f.vs.digest().hex()))
        self.ledger=self.open(f.old)
        self.keys=[Ed25519PrivateKey.generate() for _ in range(2)]
        self.configure([('node-'+str(i),'peer-'+str(i),bytes([12+i])*32) for i in range(2)])

    def open(self,cp):
        obj=rt.PeerLedger(self.root,self.f.trust,self.f.old_raw,self.prior,expected_head=cp.checkpoint_id())
        self.stack.callback(obj.close)
        return obj

    def configure(self, bindings):
        self.ids=[]
        self.bindings=bindings
        reg=IdentityRegistry(self.net)
        for key,(node,peer,transport) in zip(self.keys,bindings):
            identity=PeerIdentity(fixture.pub(key),transport)
            self.ids.append(identity)
            legacy=LegacyBinding(identity.identity_id(),node,peer,transport)
            statement=BindingStatement(self.net,1,identity,legacy)
            reg.bootstrap(SignedBinding(statement,key.sign(statement.message())))
        self.raw=registry_bytes(reg)

    def advance(self, sender=0, seq=1):
        parent=self.ledger.anchor
        core=WindowRecordCore(self.ids[sender].identity_id(),TOPIC,b'R'*32,seq,
            parent.block_id,None,registry_digest(self.net,self.raw))
        records=[ledger_record(core,sign1_ed25519(core.encode(),self.keys[sender]))]
        prepared=self.ledger.prepare(records,self.raw)
        votes=[FinalityVote(v.validator_id,key.sign(prepared.vote_message))
               for v,key in zip(self.f.vs.validators,self.f.keys)]
        with self.assertRaises(ValueError):
            self.ledger.commit(prepared,votes[:2],registry=self.raw)
        cp,opts=self.ledger.commit(prepared,votes[:3],registry=self.raw)
        folder=self.ledger.receipt.parent
        digest=sha256((folder/'candidate.json').read_bytes()).hexdigest()
        review=dict(candidate_sha256=digest,publisher=self.ids[sender],registry_bytes=self.raw)
        dest=self.root.parent/(cp.checkpoint_id().hex()+'.json')
        with self.assertRaises(ValueError):
            self.ledger.export(opts,dest,registry_review=review)
        path=self.ledger.export(opts,dest,registry_review=review,public_export_authorized=True)
        return cp,live.parse(path.read_bytes())

    def test_roll_forward_restart_and_replay(self):
        with self.assertRaises(BlockingIOError):
            self.open(self.f.old)
        cp,_=self.advance()
        with self.assertRaises(ValueError):
            self.advance(1,1)
        cp2,_=self.advance(1,2)
        self.ledger.close()
        with self.assertRaises(ValueError):
            self.open(cp)
        again=self.open(cp2)
        self.assertEqual(again.anchor,cp2)
        again.close()
        (again.receipt.parent/'registry.bin').write_bytes(b'bad')
        with self.assertRaises(ValueError):
            self.open(cp2)

    def test_transition_review_cannot_change_active_set(self):
        from hashburst_tep import governance as g
        vs=self.f.vs
        members=tuple(g.GovernanceMember(v.validator_id,v.public_key,g.ACTIVE) for v in vs.validators)
        initial=g.GovernanceState(b'F'*32,1,members)
        m=members[0]
        proposal=g.GovernanceProposal(initial.federation_id,1,m.validator_id,m.public_key,
            m.public_key,g.ACTIVE,g.SUSPENDED,b'Q'*32)
        votes=[g.GovernanceVote(v.validator_id,key.sign(proposal.vote_message(vs)))
               for v,key in zip(vs.validators,self.f.keys)]
        def review(changes):
            return self.ledger.review_transitions(initial,changes,ledger_state_digest=initial.digest())
        with self.assertRaises(ValueError):
            review([(proposal,votes[:2])])
        with self.assertRaises(ValueError):
            review([(proposal,votes)]*2)
        result=review([(proposal,votes)])
        self.assertEqual((result['version'],result['applied']),(2,False))
        self.assertEqual(self.ledger.engine.validator_set.digest(),vs.digest())

    def test_retired_validator_does_not_vote_on_replacement_or_successor(self):
        from hashburst_tep import governance as g, peer_turnover as turn
        vs = self.f.vs
        keys = {v.validator_id:k for v,k in zip(vs.validators,self.f.keys)}
        retired = vs.validators[0].validator_id
        entrant = b'E'*32
        keys[entrant] = Ed25519PrivateKey.generate()
        members = tuple(g.GovernanceMember(v.validator_id,v.public_key,g.ACTIVE)
                        for v in vs.validators)
        new = g.GovernanceMember(entrant,keys[entrant].public_key().public_bytes_raw(),g.ENROLLED)
        initial = state = g.GovernanceState(b'F'*32,1,members+(new,))
        def sign(group, message):
            return tuple(FinalityVote(v.validator_id,keys[v.validator_id].sign(message))
                         for v in group.ordered() if v.validator_id != retired)[:group.threshold()]
        changes = []
        for who,target in [(retired,g.SUSPENDED),(entrant,g.CANDIDATE),
                           (entrant,g.PENDING_ACTIVATION),(entrant,g.ACTIVE)]:
            m = next(x for x in state.members if x.validator_id == who)
            proposal = g.GovernanceProposal(state.federation_id,state.version,who,m.public_key,
                m.public_key,m.state,target,bytes([state.version])*32)
            group = state.active_validator_set()
            signatures = sign(group,proposal.vote_message(group))
            changes.append((proposal,signatures))
            state = g.apply_governance(state,proposal,signatures,group)
        args = (self.ledger,initial,changes)
        pin = dict(retained_digest=initial.digest())
        message,current = turn.transition(*args,**pin)
        self.assertNotIn(retired,{v.validator_id for v in current.validators})
        approvals = sign(vs,message)
        with self.assertRaises(ValueError):
            turn.successor(*args,approvals[:2],**pin)
        with self.assertRaises(ValueError):
            turn.transition(*args,retained_digest=b'X'*32)
        proof = turn.successor(*args,approvals,**pin)
        votes = sign(current,proof[2].vote_message)
        # Ensure the newcomer actually participates.
        votes = votes[:2]+(FinalityVote(entrant,keys[entrant].sign(proof[2].vote_message)),)
        with self.assertRaises(ValueError):
            turn.receipt_message(*proof,sign(vs,proof[2].vote_message)[:2]+(
                FinalityVote(retired,keys[retired].sign(proof[2].vote_message)),))
        ack,_ = turn.receipt_message(*proof,votes)
        confirmations = sign(current,ack)
        with self.assertRaises(ValueError):
            turn.verify_turnover(*args,approvals,votes,confirmations[:2],**pin)
        result = turn.verify_turnover(*args,approvals,votes,confirmations,**pin)
        self.assertEqual((result['version'],result['quorum'],result['applied']),(5,3,False))
        self.assertEqual(self.ledger.engine.validator_set.digest(),vs.digest())
        from hashburst_tep import peer_epoch as epoch
        from hashburst_tep.peer_finality import PeerRound
        from hashburst_tep.anti_equivocation import PersistentVoteLock
        cert = epoch.certificate(changes,approvals,votes,confirmations)
        path,head = epoch.stage(self.ledger,initial,cert,**pin)
        def reopen(expected):
            return epoch.EpochLedger(path,self.ledger,initial,expected_head=expected,**pin)
        ledger = reopen(head)
        try:
            self.assertEqual(ledger.governance.digest(),state.digest())
            self.assertNotIn(retired.hex(),ledger.trust.members)
            rnd = PeerRound(ledger)
            own = [(i,PersistentVoteLock(path/i.hex()),keys[i].sign) for i in
                   (entrant,vs.validators[1].validator_id,vs.validators[2].validator_id)]
            with self.assertRaises(ValueError):
                rnd.vote(retired,own[0][1],keys[retired].sign)
            ballots = [rnd.vote(*o) for o in own]
            acks = [rnd.acknowledge(ballots,*o) for o in own]
            cp,_ = rnd.finalize(ballots,acks)
        finally:
            ledger.close()
        with self.assertRaises(ValueError):
            reopen(head)
        again = reopen(cp.checkpoint_id())
        self.assertEqual(again.anchor,cp)
        again.close()
        (path/'transition.bin').write_bytes(cert[:-1])
        with self.assertRaises(ValueError):
            reopen(cp.checkpoint_id())

    def test_raw_rejected(self):
        self.ledger.close()
        self.prior.write_bytes(self.f.old.encode())
        with self.assertRaises(ValueError):
            self.open(self.f.old)

    def reach(self,i,host,port):
        stmt=ReachabilityStatement(self.net,self.ids[i].identity_id(),1,host,port)
        return SignedReachability(stmt,self.keys[i].sign(stmt.message()))

    def test_directory_and_preview(self):
        cp,candidate=self.advance()
        urls=self.f.servers(self.stack,candidate=candidate,checkpoint=cp)
        state=live.State(self.root.parent/'reader',self.f.trust)
        self.stack.callback(state.close)
        def exchange(target,q):
            self.assertEqual(target,self.bindings[1])
            row=peer_reply(q,cp.checkpoint_id(),self.ids[1],self.reach(1,'8.8.8.8',47777),self.keys[1].sign)
            return target,('8.8.8.8',47777),row
        engine=SimpleNamespace(node_id='node-0',peer_id='peer-0',presence_exchange=exchange,
            crypto=SimpleNamespace(pubkey_hex=self.bindings[0][2].hex()))
        engine.app_ready=True
        view=pp.PeerDirectory(state,lambda d:self.raw,engine,local_sign=self.keys[0].sign)
        self.assertEqual(view.read('/v1/tep/registry')[0],503)
        result=view.refresh(urls,loopback_test=True)
        self.assertEqual(len(result['peers']),1)
        code,raw = view.read('/v1/tep/registry')
        public_code,public=view.read('/api/hashburst/tep/registry')
        self.assertEqual((code,public_code),(200,200))
        self.assertNotIn('local_signature',live.parse(public))
        self.assertIn('local_signature',live.parse(raw))
        obj=live.parse(raw)
        self.assertEqual((code,obj['confirmed'],obj['dns_source']),(200,2,'tep_ledger_test'))
        self.assertNotIn(b'8.8.8.8',raw)
        with patch.object(pp.time,'time',return_value=obj['expires_at']):
            self.assertEqual(view.read('/v1/tep/registry')[0],503)
        self.assertFalse(view.admission_preview(self.bindings[0])['activation'])
        with self.assertRaises(ValueError):
            view.admission_preview(('151','unknown',bytes(32)))
        with self.assertRaises(ValueError):
            view.refresh(urls,loopback_test=True)
        self.assertEqual(view.read('/api/nodes')[0],503)


class HistoricalGenesis(unittest.TestCase):
    def test_real_g4_public_keys(self):
        from hashburst_tep.network_genesis import ProductionGenesis,ConsensusParameters,VDFParameters
        pairs = [
            ('e1f93d4f0642c2b4cac0f901e6c94d821849ec4a4e16923c49cc8cf647a4b257',
             'bc1c4305fa871fbfd448320e259eeb8d63cca0e6d1fbc825544c7f2f13166ec1'),
            ('464df10f06ecf66665cc243584837b9788243cc93bf2b61faf1f7b676cf8e1ac',
             '492f096781c2cc880c67d87ac0b139b5c6db3671fdd31bbd7204751ec9b4bc2f'),
            ('bc96b62d8cb1448e053a44a2bdf5d99a8b776e8a6ebe70a2cbb40bfdb551c273',
             '2e3600e612eeaa37c6f9d98cc45f0770b745558681bf8e933daa11b28eec8f9b'),
            ('ae434ca6d25281f36519364cedce0817fe5882936f4570f831880e708137bfa2',
             '16269604e9f2f95907450279fa0409960bd985f83d18a38f0cf25299f499906e'),
        ]
        vs=rt.ValidatorSet(1,tuple(rt.Validator(bytes.fromhex(i),bytes.fromhex(k)) for i,k in pairs))
        genesis=ProductionGenesis(bytes.fromhex('e7e05608618c0825af3ab3f92b329d6fce0c083d2c39825025467439f36ff12e'),
            bytes.fromhex('d1049514bcecb0119633e72034aa5757607ca1879faaef82a2568acf767b9e44'),1,vs,
            ConsensusParameters(2,3,30),VDFParameters(b'CG-WESO-v1',1024,4096))
        self.assertEqual(genesis.genesis_id().hex(),rt.G4)
        self.assertEqual(vs.digest().hex(),rt.SET)
        self.assertEqual(vs.threshold(),3)
