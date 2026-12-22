"""Synthetic public evidence tests; never a mainnet federation acceptance."""
import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from hashlib import sha256
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

SOURCE_ROOT = str(Path(__file__).resolve().parents[1] / "src")
sys.path.insert(0, SOURCE_ROOT)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hashburst_tep.checkpoint import Checkpoint
from hashburst_tep.federation import Validator, ValidatorSet, QuorumCertificate, FinalityVote
from hashburst_tep.network_genesis import ProductionGenesis, ConsensusParameters, VDFParameters
from hashburst_tep.mainnet_observer import ObserverState, verify_evidence


def sample():
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    vs = ValidatorSet(1, tuple(Validator(bytes([i+1])*32,
        key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)) for i, key in enumerate(keys)))
    genesis = ProductionGenesis(b"N"*32, b"C"*32, 1, vs,
        ConsensusParameters(2, 3, 30), VDFParameters(b"CG-WESO-v1", 1024, 4096))
    unsigned = QuorumCertificate(1, vs.digest(), genesis.network_id, 8, b"B"*32, ())
    votes = tuple(FinalityVote(validator.validator_id, key.sign(unsigned.message()))
                  for validator, key in zip(vs.validators[:3], keys[:3]))
    qc = QuorumCertificate(1, vs.digest(), genesis.network_id, 8, b"B"*32, votes)
    cp = Checkpoint(genesis.network_id, qc.count, b"H"*32, qc.block_id,
                    genesis.vdf.digest(), vs.version, qc.digest())
    obj = {"schema": "hb-tep-mainnet-observer-evidence-v1", "genesis": {
        "network_id": genesis.network_id.hex(), "chain_id": genesis.chain_id.hex(),
        "protocol_version": 1, "validator_set_version": 1,
        "validators": [{"id": x.validator_id.hex(), "public_key": x.public_key.hex()} for x in vs.validators],
        "consensus": {"numerator": 2, "denominator": 3, "max_clock_skew_seconds": 30},
        "vdf": {"suite": "CG-WESO-v1", "discriminant_bits": 1024, "iterations": 4096}},
        "checkpoint": cp.encode().hex(), "qc": {
            "validator_set_version": 1, "validator_set_digest": vs.digest().hex(),
            "network_id": qc.network_id.hex(), "count": qc.count, "block_id": qc.block_id.hex(),
            "votes": [{"id": x.validator_id.hex(), "signature": x.signature.hex()} for x in votes]}}
    return obj, genesis.genesis_id().hex(), cp.checkpoint_id().hex()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.obj, self.gid, self.cid = sample()
        self.raw = encode(self.obj)
        self.pins = (sha256(self.raw).hexdigest(), self.gid, self.cid)
        self.source = self.root / "public-evidence.json"
        self.source.write_bytes(self.raw)
        self.state = self.root / "state"

    def test_valid(self):
        result = verify_evidence(self.raw, *self.pins)
        self.assertEqual(result["finalized_count"], 8)

    def verify_changed(self, obj):
        raw = encode(obj)
        return verify_evidence(raw, sha256(raw).hexdigest(), self.gid, self.cid)

    def test_wrong_digest(self):
        with self.assertRaises(ValueError):
            verify_evidence(self.raw, "00"*32, self.gid, self.cid)

    def test_foreign_genesis(self):
        with self.assertRaises(ValueError):
            verify_evidence(self.raw, self.pins[0], "00"*32, self.cid)

    def test_wrong_checkpoint(self):
        with self.assertRaises(ValueError):
            verify_evidence(self.raw, self.pins[0], self.gid, "00"*32)

    def test_tampered_quorum(self):
        obj = copy.deepcopy(self.obj)
        obj["qc"]["votes"][0]["signature"] = "00"*64
        with self.assertRaises(ValueError):
            self.verify_changed(obj)

    def test_invalid_quorum_even_when_checkpoint_repinned(self):
        for kind in ("insufficient", "invalid-signature", "duplicate-voter"):
            with self.subTest(kind=kind):
                obj = copy.deepcopy(self.obj)
                q = obj["qc"]
                if kind == "insufficient":
                    q["votes"] = q["votes"][:2]
                elif kind == "invalid-signature":
                    q["votes"][0]["signature"] = "00"*64
                else:
                    q["votes"][0] = q["votes"][1]
                self._assert_repinned_qc_rejected(obj)

    def _assert_repinned_qc_rejected(self, obj):
        from hashburst_tep.checkpoint import decode_checkpoint
        from dataclasses import replace
        q = obj["qc"]
        qc = QuorumCertificate(q["validator_set_version"], bytes.fromhex(q["validator_set_digest"]),
            bytes.fromhex(q["network_id"]), q["count"], bytes.fromhex(q["block_id"]),
            tuple(FinalityVote(bytes.fromhex(x["id"]), bytes.fromhex(x["signature"])) for x in q["votes"]))
        cp = replace(decode_checkpoint(bytes.fromhex(obj["checkpoint"])), quorum_certificate_digest=qc.digest())
        obj["checkpoint"] = cp.encode().hex()
        raw = encode(obj)
        with self.assertRaises(ValueError):
            verify_evidence(raw, sha256(raw).hexdigest(), self.gid, cp.checkpoint_id().hex())

    def test_duplicate_keys(self):
        raw = b'{"schema":"duplicate",' + self.raw[1:]
        with self.assertRaises(ValueError):
            verify_evidence(raw, sha256(raw).hexdigest(), self.gid, self.cid)

    def test_state_continuity_lock_and_no_rebinding(self):
        state = ObserverState(self.state, self.source, self.pins)
        try:
            self.assertFalse(state.health()["network_connected"])
            with self.assertRaises(BlockingIOError):
                ObserverState(self.state, self.source, self.pins)
        finally:
            state.close()
        receipt = self.state / "accepted-checkpoint.json"
        before = receipt.read_bytes()
        restarted = ObserverState(self.state, self.source, self.pins)
        restarted.close()
        self.assertEqual(before, receipt.read_bytes())
        obj, gid, cid = sample()
        raw = encode(obj)
        other = self.root / "foreign.json"
        other.write_bytes(raw)
        with self.assertRaises(ValueError):
            ObserverState(self.state, other, (sha256(raw).hexdigest(), gid, cid))
        self.assertEqual(before, receipt.read_bytes())

    def test_no_symlink_state_or_evidence(self):
        self.state.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            ObserverState(self.state, self.source, self.pins)
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaises(OSError):
            ObserverState(self.root / "other", link, self.pins)

    def test_actual_process_health_stop_restart_and_tamper(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        args = [sys.executable, "-m", "hashburst_tep.mainnet_observer",
                "--state-dir", str(self.state), "--evidence", str(self.source),
                "--evidence-sha256", self.pins[0], "--genesis-id", self.gid,
                "--checkpoint-id", self.cid, "--port", str(port)]
        url = f"http://127.0.0.1:{port}/health"
        def start():
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                    env={**os.environ, "PYTHONPATH": SOURCE_ROOT})
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read().decode())
                    try:
                        with urlopen(url, timeout=.2) as res:
                            return proc, json.load(res)
                    except (URLError, TimeoutError):
                        time.sleep(.05)
                self.fail("observer health did not start")
            except BaseException:
                stop(proc)
                raise
        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stderr.close()
        proc, first = start()
        try:
            self.assertTrue(first["canonical_checkpoint_verified"])
            self.assertFalse(first["live_federation_verified"])
            with self.assertRaises(HTTPError) as err:
                urlopen(url.replace("/health", "/vote"), timeout=1)
            self.assertEqual(err.exception.code, 404)
            self.source.write_bytes(b"tampered")
            with self.assertRaises(HTTPError) as err:
                urlopen(url, timeout=1)
            self.assertEqual(err.exception.code, 503)
        finally:
            stop(proc)
        with self.assertRaises(URLError):
            urlopen(url, timeout=.2)
        self.source.write_bytes(self.raw)
        proc, second = start()
        try:
            self.assertEqual(first, second)
        finally:
            stop(proc)


if __name__ == "__main__":
    unittest.main()
