"""Synthetic keys only. Exercise native receipt -> restricted export -> local read."""
import unittest
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import test_ledger_discovery as directory
from hashburst_tep import mainnet_live as live
from hashburst_tep.identity import PeerIdentity


class TestRegistryExport(unittest.TestCase):
    def setUp(self):
        d = self.directory = directory.TestDirectory()
        d.setUp()
        self.addCleanup(d.doCleanups)
        d.enroll(range(4))
        d.stack.close()
        f = self.fixture = d.f
        f.candidate = live.parse((f.root / "candidate.json").read_bytes(), live.MAX_MESSAGE)
        f.new_raw = bytes.fromhex(f.candidate["evidence"])
        f.new = f.trust.evidence(f.new_raw)
        self.args = f.native_export_inputs()
        self.review = dict(candidate_sha256=sha256(live.canonical(f.candidate)).hexdigest(),
                           publisher=d.publisher, registry_bytes=d.raw)

    def test_default_refuses(self):
        with self.assertRaisesRegex(ValueError, "nonempty"):
            live.export_finalized_candidate(self.fixture.trust, **self.args)
        self.assertFalse(self.args["destination"].exists())

    def test_negative(self):
        wrong = PeerIdentity(b"Q"*32, b"A"*32)
        for override in [dict(candidate_sha256="0"*64), dict(publisher=wrong),
                         dict(registry_bytes=b"other"), dict(extra=True)]:
            with self.subTest(field=next(iter(override))), self.assertRaises(ValueError):
                live.export_finalized_candidate(self.fixture.trust, **self.args,
                                                registry_review={**self.review, **override})
            self.assertFalse(self.args["destination"].exists())
        with self.assertRaises(ValueError):
            live.export_finalized_candidate(self.fixture.trust, registry_review=self.review,
                                            **{**self.args, "public_export_authorized":False})
        self.assertFalse(self.args["destination"].exists())

    def test_native_export_to_loopback(self):
        f, d = self.fixture, self.directory
        path = live.export_finalized_candidate(f.trust, **self.args, registry_review=self.review)
        self.assertEqual(path.read_bytes(), live.canonical(f.candidate))
        self.assertNotIn(d.raw.hex().encode(), path.read_bytes())
        d.urls = f.servers(d.stack, candidate=live.parse(path.read_bytes(),live.MAX_MESSAGE),
                           checkpoint=f.new)
        observed = d.refresh()
        self.assertEqual((observed["registered"], len(observed["peers"]), observed["dns_source"]),
                         (4,3,"tep_ledger_test"))

    def test_explicit_digest_does_not_authorize_wrong_signature_or_topic(self):
        from hashburst_tep import ledger_discovery as ld
        from hashburst_tep.encoding import loads, dumps
        for field in ("signature", "topic", "second-record"):
            header, records = loads(bytes.fromhex(self.fixture.candidate["block"]))
            if field == "signature":
                records[0][2] = b"invalid"
            elif field == "topic":
                records[0][0][2] = b"Z"*32
            else:
                records.append(records[0])
            changed = dict(self.fixture.candidate, block=dumps([header, records]).hex())
            raw = live.canonical(changed)
            review = dict(self.review, candidate_sha256=sha256(raw).hexdigest())
            with self.subTest(field=field), self.assertRaises(ValueError):
                ld.check_export_review(review, raw, self.fixture.new)

