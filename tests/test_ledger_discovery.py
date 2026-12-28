"""Ephemeral federation and live challenge tests. No production key or host."""
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import threading
import unittest
from contextlib import ExitStack
from http.client import HTTPConnection
from unittest.mock import patch
from wsgiref.simple_server import make_server

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hashburst_tep import ledger_discovery as ld
from hashburst_tep import mainnet_live as live
from hashburst_tep.cose_sign1 import sign1_ed25519
from hashburst_tep.discovery import ReachabilityStatement, SignedReachability
from hashburst_tep.encoding import dumps
from hashburst_tep.identity import PeerIdentity, LegacyBinding
from hashburst_tep.identity_binding import SignedBinding, BindingStatement
from hashburst_tep.ledger import block_id
from hashburst_tep.records import body_root
from hashburst_tep.records_v2 import WindowRecordCore, ledger_record
from hashburst_tep.registry import IdentityRegistry
from hashburst_tep.registry_persistence import registry_bytes

from hashburst_tep.ledger_discovery_host import Broker
import test_mainnet_live as fixture


class TestDirectory(unittest.TestCase):
    def setUp(self):
        self.f = fixture.LiveTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.net = self.f.genesis.network_id
        self.auth = Ed25519PrivateKey.generate()
        self.publisher = PeerIdentity(fixture.pub(self.auth), b'A'*32)
        self.peers = [Ed25519PrivateKey.generate() for _ in range(7)]
        self.count = 0
        self.seq = 1
        self.online = {0, 1, 2}
        self.state = live.State(self.f.root / 'state', self.f.trust)
        self.addCleanup(self.state.close)
        self.view = ld.LiveDirectory(self.state, self.publisher, lambda d: self.raw, self.prove)

    def enroll(self, ids, wrong=False, signature_key=None):
        reg = IdentityRegistry(self.net)
        self.known = {}
        for i in ids:
            k = self.peers[i]
            p = PeerIdentity(fixture.pub(k), bytes([30+i])*32)
            leg = LegacyBinding(p.identity_id(), 'n'+str(i), 'p'+str(i), p.transport_public_key)
            stmt = BindingStatement(self.net, 1, p, leg)
            reg.bootstrap(SignedBinding(stmt, k.sign(stmt.message())))
            self.known[i] = p
        self.raw = registry_bytes(reg)
        self.count += 1
        old = self.state.anchor
        core = WindowRecordCore(self.publisher.identity_id(), ld.TOPIC, b'P'*32, self.count,
                                old.block_id, None, ld.registry_digest(self.net, self.raw))
        records = [ledger_record(core, sign1_ed25519(core.encode(), signature_key or self.auth))]
        h = [1,old.count+1,old.h,old.block_id,b'I'*32,self.f.genesis.vdf.suite,
             self.f.genesis.vdf.digest(),body_root([core.record_id()])]
        cp, raw = self.f.evidence(h[1], h[4], block_id(h,records))
        cand = dict(schema=live.CANDIDATE_SCHEMA, parent_checkpoint_id=old.checkpoint_id().hex(),
                    evidence=raw.hex(), block=dumps([h,records]).hex())
        self.stack.close()
        self.urls = self.f.servers(self.stack, candidate=cand, checkpoint=cp)
        if wrong:
            self.raw += b'x'

    def prove(self, cp, nonce, addresses):
        for i in self.online:
            p = self.known[i]
            self.assertIn(p.ledger_address(self.net),addresses)
            s = ReachabilityStatement(self.net, p.identity_id(), self.seq, '8.8.8.'+str(i+1), 47777)
            reach = SignedReachability(s,self.peers[i].sign(s.message()))
            yield reach, self.peers[i].sign(ld.challenge_message(cp,nonce,reach))

    def refresh(self):
        return self.view.refresh(self.urls, loopback_test=True)

    def test_real_quorum_and_http_including_offline_new_and_revoked(self):
        self.enroll(range(4))
        v = self.refresh()
        self.assertEqual((v['registered'],len(v['peers']),v['dns_source']),(4,3,'tep_ledger_test'))
        self.enroll(range(1,7))
        self.online = {1,2,3,4,5,6}
        self.seq += 1
        r = self.refresh()
        self.assertEqual({x['id'] for x in r['peers']},{'n1','n2','n3','n4','n5','n6'})
        srv = make_server('127.0.0.1',0,self.view)
        try:
            for path,key in [('/api/tep/peers','peers'),('/api/nodes',None)]:
                t = threading.Thread(target=srv.handle_request,daemon=True)
                t.start()
                c = HTTPConnection('127.0.0.1',srv.server_port,timeout=2)
                c.request('GET',path)
                reply = c.getresponse()
                self.assertEqual(reply.status,200)
                rows = json.loads(reply.read())
                self.assertEqual(len(rows[key] if key else rows),6)
                c.close()
                t.join(1)
        finally:
            srv.server_close()

    def test_heartbeat_cannot_keep_rows(self):
        self.enroll(range(4))
        self.refresh()
        self.online = set()
        self.assertEqual(self.refresh()['peers'],[])
        with patch.object(ld.time,'monotonic',return_value=self.view._snapshot[0]+31):
            self.assertEqual(self.view.read('/api/nodes')[0],503)

    def test_tampered_blob(self):
        self.enroll(range(4),wrong=True)
        with self.assertRaisesRegex(ValueError,'uncommitted'):
            self.refresh()
        self.assertEqual(self.view.read('/api/tep/peers')[0],503)

    def test_wrong_authority(self):
        self.enroll(range(4),signature_key=self.peers[0])
        with self.assertRaisesRegex(ValueError,'invalid registry'):
            self.refresh()

    def test_bad_presence_and_quorum_loss(self):
        self.enroll(range(4))
        self.refresh()
        self.seq += 1
        self.view.challenge = lambda c,n,a:self.prove(c,b'Z'*32,a)
        with self.assertRaises(InvalidSignature):
            self.refresh()
        self.assertEqual(self.view.read('/api/nodes')[0],503)
        self.urls = dict(list(self.urls.items())[:2])
        with self.assertRaises(ValueError):
            self.refresh()

    def test_restart_rejects_reuse(self):
        self.enroll(range(4))
        self.refresh()
        self.state.close()
        self.state = live.State(self.f.root / 'state', self.f.trust)
        self.addCleanup(self.state.close)
        self.view = ld.LiveDirectory(self.state, self.publisher, lambda d:self.raw,self.prove)
        with self.assertRaisesRegex(ValueError,'replayed'):
            self.refresh()

    def test_missing_ledger_entry(self):
        self.urls = self.f.servers(self.stack)
        with self.assertRaisesRegex(ValueError,'no finalized registry'):
            self.refresh()

    def test_legacy_contacts_do_not_enter_registry(self):
        self.enroll(range(4))
        self.view.challenge = lambda *a: [({'online':True},b'x')]
        with self.assertRaisesRegex(ValueError,'signed reachability'):
            self.refresh()

    def test_broker_schema_and_strict_hex(self):
        b = Broker(self.f.root / 'broker')
        self.enroll(range(4))
        with patch.object(b,'exchange',return_value={'registry_cbor':self.raw.hex()}):
            self.assertEqual(b.registry(b't'*32),self.raw)
        with patch.object(b,'exchange',return_value={'replies':[{'online':True}]}):
            with self.assertRaises(ValueError):
                list(b.challenge(b'a'*32,b'b'*32,(b'c'*32,)))
        with patch.object(b,'exchange',return_value={'registry_cbor':'xx'}):
            with self.assertRaises(ValueError):
                b.registry(b't'*32)

    def test_only_local_read_requests(self):
        seen = []
        start = lambda result,_: seen.append(result)
        self.view({'REMOTE_ADDR':'192.0.2.1','REQUEST_METHOD':'GET'},start)
        self.view({'REMOTE_ADDR':'127.0.0.1','REQUEST_METHOD':'POST'},start)
        self.assertEqual(seen,['403 Forbidden','405 Method Not Allowed'])
