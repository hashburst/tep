"""Loopback-only host process for authenticated TEP checkpoint observation.

This is not a validator, network peer, enrollment authority or consensus engine.
It serves only a pinned, independently admitted public genesis/checkpoint.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import stat
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from .checkpoint import atomic_write, decode_checkpoint
from .federation import FinalityVote, QuorumCertificate, Validator, ValidatorSet, verify_qc
from .network_genesis import ConsensusParameters, ProductionGenesis, VDFParameters

LIMIT = 1024 * 1024


def _hex(value, size):
    if not isinstance(value, str) or len(value) != size * 2:
        raise ValueError("invalid hex field length")
    decoded = bytes.fromhex(value)
    if decoded.hex() != value:
        raise ValueError("noncanonical hex field")
    return decoded


def _keys(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise ValueError("unsupported evidence schema")
    return value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("evidence must be a regular file")
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("evidence exceeds size limit")
    return data


def verify_evidence(raw, expected_sha256, expected_genesis_id, expected_checkpoint_id):
    """Use canonical v1.0 verification, with independent public trust pins.

    The initial validator set is the only supported set here. An independently
    verified governance-transition chain is required for subsequent sets.
    A QC signs the block ID, not every checkpoint field: the independent
    checkpoint ID pin is essential.
    """
    if len(raw) > LIMIT or sha256(raw).digest() != _hex(expected_sha256, 32):
        raise ValueError("evidence SHA256 mismatch")
    obj = _keys(json.loads(raw, object_pairs_hook=_unique_pairs),
                "schema genesis checkpoint qc")
    if obj["schema"] != "hb-tep-mainnet-observer-evidence-v1":
        raise ValueError("unsupported evidence schema")
    g = _keys(obj["genesis"],
              "network_id chain_id protocol_version validator_set_version validators consensus vdf")
    vs = ValidatorSet(g["validator_set_version"], tuple(
        Validator(_hex(row["id"], 32), _hex(row["public_key"], 32))
        for row in (_keys(row, "id public_key") for row in g["validators"])))
    c = _keys(g["consensus"], "numerator denominator max_clock_skew_seconds")
    v = _keys(g["vdf"], "suite discriminant_bits iterations")
    genesis = ProductionGenesis(
        _hex(g["network_id"], 32), _hex(g["chain_id"], 32), g["protocol_version"], vs,
        ConsensusParameters(c["numerator"], c["denominator"], c["max_clock_skew_seconds"]),
        VDFParameters(v["suite"].encode("ascii"), v["discriminant_bits"], v["iterations"]))
    if genesis.genesis_id() != _hex(expected_genesis_id, 32):
        raise ValueError("foreign genesis")
    if (c["numerator"], c["denominator"]) != (2, 3):
        raise ValueError("unsupported finality threshold")
    if not isinstance(obj["checkpoint"], str) or len(obj["checkpoint"]) > 4096:
        raise ValueError("invalid checkpoint encoding")
    cp = decode_checkpoint(_hex(obj["checkpoint"], len(obj["checkpoint"]) // 2))
    if cp.checkpoint_id() != _hex(expected_checkpoint_id, 32):
        raise ValueError("checkpoint pin mismatch")
    q = _keys(obj["qc"], "validator_set_version validator_set_digest network_id count block_id votes")
    qc = QuorumCertificate(
        q["validator_set_version"], _hex(q["validator_set_digest"], 32),
        _hex(q["network_id"], 32), q["count"], _hex(q["block_id"], 32),
        tuple(FinalityVote(_hex(row["id"], 32), _hex(row["signature"], 64))
              for row in (_keys(row, "id signature") for row in q["votes"])))
    if (cp.count == 0 or cp.network_id != genesis.network_id or
        cp.vdf_params_hash != genesis.vdf.digest() or
        cp.validator_set_version != vs.version or qc.network_id != cp.network_id or
        qc.count != cp.count or qc.block_id != cp.block_id or
        qc.digest() != cp.quorum_certificate_digest or not verify_qc(qc, vs)):
        raise ValueError("checkpoint or quorum binding rejected")
    return {
        "genesis_id": genesis.genesis_id().hex(), "network_id": genesis.network_id.hex(),
        "chain_id": genesis.chain_id.hex(), "checkpoint_id": cp.checkpoint_id().hex(),
        "finalized_count": cp.count, "validator_set_version": vs.version,
        "quorum_certificate_digest": qc.digest().hex(),
        "evidence_sha256": expected_sha256,
    }


def _state_path(directory, name):
    return directory / name


def _receipt(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


class ObserverState:
    """Exclusive private state. No silent replacement or downgrade of a pin."""

    def __init__(self, directory, source, pins):
        self.directory = Path(directory)
        self.source = Path(source)
        self.pins = pins
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = self.directory.lstat()
        if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or
                stat.S_IMODE(mode.st_mode) != 0o700):
            raise ValueError("state directory must be private and owner-controlled")
        lock = self.directory / "observer.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        self.lock = os.fdopen(fd, "rb+")
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("unsafe observer lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.record = verify_evidence(_read(self.source), *pins)
            self.receipt = _state_path(self.directory, "accepted-checkpoint.json")
            if self.receipt.exists() or self.receipt.is_symlink():
                self._verify_receipt()
            else:
                atomic_write(self.receipt, _receipt(self.record))
        except BaseException:
            self.close()
            raise

    def _verify_receipt(self):
        info = self.receipt.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o600 or _read(self.receipt) != _receipt(self.record)):
            raise ValueError("persistent checkpoint changed; explicit migration required")

    def health(self):
        self._verify_receipt()
        if verify_evidence(_read(self.source), *self.pins) != self.record:
            raise ValueError("evidence changed")
        return {
            "status": "ok", "role": "checkpoint-observer",
            "canonical_checkpoint_verified": True,
            "network_connected": False, "validator_active": False,
            "live_federation_verified": False, **self.record,
        }

    def close(self):
        self.lock.close()


def serve(state, port):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/health":
                self.send_error(404)
                return
            try:
                payload = state.health()
                status = 200
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                payload = {"status": "hold", "canonical_checkpoint_verified": False}
                status = 503
            body = _receipt(payload)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", port), Handler) as server:
        server.serve_forever(poll_interval=0.25)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--evidence-sha256", required=True)
    parser.add_argument("--genesis-id", required=True)
    parser.add_argument("--checkpoint-id", required=True)
    parser.add_argument("--port", required=True, type=int)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    state = ObserverState(args.state_dir, args.evidence,
                          (args.evidence_sha256, args.genesis_id, args.checkpoint_id))
    try:
        serve(state, args.port)
    finally:
        state.close()


if __name__ == "__main__":
    main()
