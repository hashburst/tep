"""Optional cross-repository test. Only disposable X25519 keys and UDP loopback."""
import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root/'src'),str(root/'tests')]
import test_peer_runtime as fixture
from hashburst_tep import mainnet_live as live, peer_presence as pp
from hashburst_tep.discovery import ReachabilityTable
from hashburst_tep.registry_persistence import load_registry_bytes
from tests.test_r7c5_presence import Pair


class CrossRepository(fixture.Runtime):
    def test_authenticated_presence(self):
        pair=Pair()
        self.stack.callback(pair.doCleanups)
        pair.setUp()
        self.configure([pair.target(e) for e in pair.nodes])
        cp,candidate=self.advance()
        urls=self.f.servers(self.stack,candidate=candidate,checkpoint=cp)
        views=[]
        for i,engine in enumerate(pair.nodes):
            state=live.State(self.root.parent/('reader'+str(i)),self.f.trust)
            self.stack.callback(state.close)
            view=pp.PeerDirectory(state,lambda d:self.raw,engine)
            state.poll(urls,loopback_test=True)
            view._select()
            engine.presence_handler=view.responder(self.ids[i],
                lambda i=i,e=engine:self.reach(i,'127.0.0.1',e.listen_port),self.keys[i].sign)
            views.append(view)
        reader=views[0]
        nonce=b'n'*32
        digest=reader._current()[3].payload_digest
        reader.read_snapshot(digest)
        registry=load_registry_bytes(self.raw)
        addresses=tuple(sorted(registry._by_address))
        replies=list(reader.challenge(cp.checkpoint_id(),nonce,addresses))
        self.assertEqual(len(replies),1)
        reach,proof=replies[0]
        self.assertEqual(ReachabilityTable(registry).update(reach).port,pair.b.listen_port)
        from hashburst_tep.ledger_discovery import challenge_message
        self.keys[1].public_key().verify(proof,challenge_message(cp.checkpoint_id(),nonce,reach))
        with self.assertRaises(ValueError):
            pair.b.presence_handler(('node-a','peer-a',bytes(32)),{})
        # Real loopback must never appear in a public directory.
        with self.assertRaisesRegex(ValueError,'public transport endpoint'):
            reader.refresh(urls,loopback_test=True)
        self.assertEqual(reader.read('/api/nodes')[0],503)


if __name__=='__main__':
    unittest.main(verbosity=2)
