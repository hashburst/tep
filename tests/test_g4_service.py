import os
import tempfile
import time
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hashburst_tep import g4_service as svc, peer_runtime as rt, peer_adjudication as adj
from hashburst_tep.checkpoint import atomic_write
from hashburst_tep.federation import Validator, ValidatorSet
from hashburst_tep.network_genesis import ProductionGenesis, ConsensusParameters, VDFParameters

encode = svc.live.canonical
g4 = (Path(__file__).resolve().parents[1]/'deploy/g4/genesis.json').read_bytes()


class Service(unittest.TestCase):
    def test_pins(self):
        engine, first = svc.boot._prepare(g4)
        self.assertEqual(engine.validator_set.threshold(), 3)
        self.assertEqual(first.block.block_id.hex(), adj.CANDIDATE)

    def test_round(self):
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        vals = tuple(Validator(bytes([n+1])*32,k.public_key().public_bytes_raw())
                     for n,k in enumerate(keys))
        vs = ValidatorSet(1, vals)
        genesis = ProductionGenesis(b'F'*32,b'D'*32,1,vs,ConsensusParameters(2,3,30),
                                    VDFParameters(b'CG-WESO-v1',1024,4096))
        obj = svc.live.parse(g4)
        obj.update(network_id=genesis.network_id.hex(),chain_id=genesis.chain_id.hex(),
                   validators=[dict(id=v.validator_id.hex(),public_key=v.public_key.hex()) for v in vals])
        raw = encode(obj)
        with patch.multiple(rt,G4=genesis.genesis_id().hex(),SET=vs.digest().hex()):
            _, first = svc.boot._prepare(raw)
            with patch.object(adj,'CANDIDATE',first.block.block_id.hex()):
                self.exercise(keys, vals, raw)

    def exercise(self, keys, vals, raw):
        session = os.urandom(32).hex()
        req = dict(session=session,op='history')
        roots, policies = [], []
        for v in vals[:3]:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            root = Path(tmp.name)
            roots.append(root)
            data = encode(dict(schema='hb-vote-lock-v1',locks={}))
            atomic_write(root/'votes.json',data)
            digest = sha256(data).hexdigest()
            row = dict(validator=v.validator_id.hex(),history='NEVER_STARTED',
                       archive_digest=os.urandom(32).hex(),lock_digest=digest,
                       governance_digest='32'*32,locks_clear=True,rule_accepted=True)
            policy = encode(dict(session=session,candidate=adj.CANDIDATE,
                                 expires=int(time.time())+600,finding=row))
            policies.append(policy)
            atomic_write(root/'retained.json',encode(dict(locks=digest,policy=sha256(policy).hexdigest())))

        def ask(i, key=None):
            return svc.handle(roots[i],raw,key or keys[i],lambda:policies[i],encode(req))

        with self.assertRaises(ValueError):
            ask(0,keys[3])
        req['op']='sign'
        with self.assertRaises(ValueError):
            ask(0)
        for op,field in zip(('history','intent','vote','confirm'),
                            ('reports','declarations','votes','confirmations')):
            req['op']=op
            if op=='intent':
                copy = req['reports'].pop()
                with self.assertRaises(ValueError):
                    ask(0)
                req['reports'].append(copy)
            req[field]=[ask(i) for i in range(3)]
        req['op']='commit'
        req['nonce']=os.urandom(32).hex()
        results=[ask(i) for i in range(3)]
        self.assertEqual(len({r['local_reopened'] for r in results}),1)
        reports = tuple((svc.finding(r['finding']),svc.FinalityVote(bytes.fromhex(r['finding']['validator']),
                         bytes.fromhex(r['signature']))) for r in req['reports'])
        check = adj.FirstReadback(raw,bytes.fromhex(session),reports,svc.votes(req['declarations']),
                                  svc.votes(req['votes']),svc.votes(req['confirmations']))
        msg = adj.READBACK + adj.dumps([1,check.review,check.checkpoint,check.evidence,
                                         check.receipt,bytes.fromhex(req['nonce'])])
        svc.boot._quorum(check.engine,svc.votes([r['readback'] for r in results]),msg)
        self.assertEqual(ask(0),results[0])
        atomic_write(roots[0]/'votes.json',data)
        with self.assertRaisesRegex(ValueError,'lease'):
            ask(0)
        (roots[1]/'votes.json').unlink()
        with self.assertRaises(FileNotFoundError):
            ask(1)
        self.assertFalse((roots[1]/'votes.json').exists())
