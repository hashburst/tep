"""End-to-end Unix transport and loopback checkpoint tests. No production inputs."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import test_ledger_discovery as fixture
from hashburst_tep.ledger_discovery_broker import RegistryRelay, peer_reply, serve
from hashburst_tep.legacy_v22_adapter import LegacyAuthenticatedEndpoint
from hashburst_tep.ledger_discovery_host import Broker
from hashburst_tep.ledger_discovery import LiveDirectory, registry_digest
from hashburst_tep.discovery import SignedReachability, ReachabilityStatement
from cryptography.exceptions import InvalidSignature


class TestRelay(unittest.TestCase):
    def setUp(self):
        self.base = b = fixture.TestDirectory()
        self.addCleanup(b.doCleanups)
        b.setUp()
        self.path = b.f.root / "presence.sock"
        self.path.parent.chmod(0o700)
        self.relay = RegistryRelay(b.net, lambda d: b.raw, self.exchange)
        self.client = Broker(self.path)
        self.seen = set()
        self.authenticated = True
        self.invalid = False
        self.wrong_endpoint = False
        b.view = LiveDirectory(b.state, b.publisher, self.client.registry, self.client.challenge)

    async def exchange(self, address, request):
        b = self.base
        self.seen.add(address)
        i, identity = next((i, p) for i, p in b.known.items() if p.ledger_address(b.net) == address)
        if i not in b.online:
            return None
        host = "8.8.8." + str(i+1)
        stmt = ReachabilityStatement(b.net, identity.identity_id(), b.seq, host, 47777)
        reach = SignedReachability(stmt, b.peers[i].sign(stmt.message()))
        row = peer_reply(request, b.state.anchor.checkpoint_id(), identity, reach, b.peers[i].sign)
        if self.invalid:
            row["proof"] = "00"*64
        event = LegacyAuthenticatedEndpoint("n"+str(i), "p"+str(i), identity.transport_public_key,
                                            host, 47778 if self.wrong_endpoint else 47777,
                                            self.authenticated)
        return event, row

    def test_end_to_end_and_revocation(self):
        b = self.base
        b.enroll(range(4))
        with serve(self.path, self.relay):
            first = b.refresh()
            self.assertEqual((len(self.seen), len(first["peers"])), (4, 3))
            self.seen.clear()
            b.enroll(range(1,7))
            b.online = set(range(1,7))
            b.seq += 1
            second = b.refresh()
            self.assertEqual(len(self.seen), 6)
            self.assertEqual({r["id"] for r in second["peers"]}, {"n"+str(i) for i in range(1,7)})
            self.assertEqual(second["dns_source"], "tep_ledger_test")
            b.online.clear()
            self.assertEqual(b.refresh()["peers"], [])
        self.assertFalse(self.path.exists())
        with self.assertRaises(FileNotFoundError):
            b.refresh()
        self.assertEqual(b.view.read("/api/nodes")[0], 503)

    def test_reject_heartbeat_and_reject_mismatch(self):
        b = self.base
        b.enroll(range(4))
        with serve(self.path, self.relay):
            b.refresh()
            b.seq += 1
            for self.authenticated, self.wrong_endpoint in [(False, False), (True, True)]:
                with self.assertRaises(ValueError):
                    b.refresh()
                self.assertEqual(b.view.read("/api/tep/peers")[0], 503)

    def test_signature_verified_independently_of_relay(self):
        self.base.enroll(range(4))
        self.invalid = True
        with serve(self.path, self.relay):
            with self.assertRaises(InvalidSignature):
                self.base.refresh()
            self.assertEqual(self.base.view.read("/api/tep/peers")[0], 503)

    def test_digest_and_atomic_selection(self):
        b = self.base
        b.enroll(range(4))
        with serve(self.path, self.relay):
            with self.assertRaises(ValueError):
                self.client.registry(b'0'*32)
            self.client.registry(registry_digest(b.net, b.raw))
            for addresses in [[], sorted(p.ledger_address(b.net) for p in b.known.values())]:
                with self.assertRaises(ValueError):
                    list(self.client.challenge(b'0'*32, b'1'*32, addresses))
        self.assertFalse(self.seen)

    def test_occupied_path_preserved(self):
        self.path.write_bytes(b'preserve')
        with self.assertRaises(ValueError):
            with serve(self.path, self.relay):
                self.fail()
        self.assertEqual(self.path.read_bytes(), b'preserve')
