"""Loopback-only shadow reader. Requires an admitted TEP payload and challenge broker."""
import argparse
from hashlib import sha256
import os
import socket
import stat
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server

from . import mainnet_live as live
from .discovery import SignedReachability, ReachabilityStatement
from .identity import PeerIdentity
from .ledger_discovery import LiveDirectory, MAX_REGISTRY
from .ledger_discovery_broker import private_parent, same_user


class Broker:
    def __init__(self, path):
        self.path = Path(path)
        live.require(self.path.is_absolute() and self.path.resolve() == self.path,
                     "absolute private broker socket required")

    def exchange(self, request):
        meta = private_parent(self.path).lstat()
        live.require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid == os.geteuid()
                     and stat.S_IMODE(meta.st_mode) == 0o600, "untrusted broker socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(4)
            s.connect(str(self.path))
            same_user(s)
            s.sendall(live.canonical(request)+b'\n')
            with s.makefile('rb') as f:
                maximum = MAX_REGISTRY*3
                raw = f.readline(maximum+1)
                live.require(raw.endswith(b'\n'), "truncated broker frame")
                return live.parse(raw, maximum)

    def registry(self, digest):
        data = self.exchange(dict(op='registry', digest=digest.hex()))
        live._keys(data, 'registry_cbor')
        return live.hex_blob(data['registry_cbor'], MAX_REGISTRY)

    def challenge(self, anchor, nonce, addresses):
        data = self.exchange(dict(op='presence', checkpoint=anchor.hex(), nonce=nonce.hex(),
                                  addresses=[v.hex() for v in addresses]))
        live._keys(data, 'replies')
        rows = data['replies']
        live.require(isinstance(rows,list) and len(rows)<=len(addresses), "reply count")
        for r in rows:
            live._keys(r, 'network_id identity_id sequence host port reach_signature proof')
            s = ReachabilityStatement(live._hex(r['network_id'],32),live._hex(r['identity_id'],32),
                                      r['sequence'],r['host'],r['port'])
            yield SignedReachability(s,live._hex(r['reach_signature'],64)),live._hex(r['proof'],64)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('config','config-sha256','evidence','state','broker'):
        parser.add_argument('--'+key, required=True)
    args = parser.parse_args()
    live.require(os.geteuid()!=0,"run as an unprivileged observer")
    raw = live.read_regular(args.config,65536)
    live.require(sha256(raw).hexdigest()==args.config_sha256, "configuration pin mismatch")
    conf = live.parse(raw)
    live._keys(conf,'evidence_sha256 genesis_id checkpoint_id publisher_signing publisher_transport validators')
    pins = tuple(conf[k] for k in ('evidence_sha256','genesis_id','checkpoint_id'))
    trust = live.Trust(live.read_regular(args.evidence,live.MAX_EVIDENCE),pins)
    authority = PeerIdentity(live._hex(conf['publisher_signing'],32),
                             live._hex(conf['publisher_transport'],32))
    broker = Broker(args.broker)
    state = live.State(args.state,trust)
    try:
        feed = LiveDirectory(state,authority,broker.registry,broker.challenge)
        with make_server('127.0.0.1',48009,feed) as server:
            threading.Thread(target=server.serve_forever,daemon=True).start()
            while True:
                started = time.monotonic()
                try:
                    v = feed.refresh(conf['validators'])
                    print("CHECKPOINT",v["finalized_count"],"REGISTERED",v["registered"],
                          "PRESENT",len(v["peers"]),flush=True)
                except Exception as exc:
                    print("DISCOVERY_UNAVAILABLE",type(exc).__name__,flush=True)
                time.sleep(max(1,10-(time.monotonic()-started)))
    finally:
        state.close()


if __name__ == '__main__':
    main()
