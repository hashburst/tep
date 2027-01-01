"""Networked, read-only checkpoint follower using pinned canonical TEP finality.

A quorum of distinct pinned validators must freshly attest the complete
checkpoint transition. The existing QC alone does not bind all checkpoint fields.
This runtime neither enrolls nor votes, and refuses unverified set transitions.
"""
from __future__ import annotations
import argparse
import fcntl
import json
import os
import secrets
import stat
import tempfile
import time
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .block import AcceptedBlock
from .checkpoint import atomic_write, decode_checkpoint
from .federation import QuorumCertificate
from .encoding import dumps, loads
from .ledger import block_id
from .mainnet_observer import verify_evidence, _hex, _keys, _unique_pairs
from .records import body_root

DOMAIN = b"HB-TEP-LIVE-CHECKPOINT-ATTESTATION-v1\x00"
ROUTE = "/v1/live-checkpoint"
MAX_EVIDENCE = 1024 * 1024
MAX_BLOCK = 256 * 1024
MAX_MESSAGE = 3 * 1024 * 1024
MAX_STATE = 32 * 1024 * 1024
MAX_HISTORY = 128
REQUEST_SCHEMA = "hb-tep-live-checkpoint-request-v1"
CANDIDATE_SCHEMA = "hb-tep-live-finalized-v1"
RESPONSE_SCHEMA = "hb-tep-live-checkpoint-response-v1"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")

def parse(raw, limit=MAX_MESSAGE):
    require(isinstance(raw, bytes) and 0 < len(raw) <= limit, "message size")
    return json.loads(raw, object_pairs_hook=_unique_pairs)

def read_regular(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode), "regular file required")
        if private:
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                    "private owner-only file required")
        raw = f.read(limit + 1)
    require(0 < len(raw) <= limit, "file size")
    return raw

def uint64(value):
    require(type(value) is int and 0 <= value < 2**64, "invalid count")
    return value

def hex_blob(value, maximum):
    require(isinstance(value, str) and len(value) % 2 == 0 and 0 < len(value) <= maximum * 2,
            "hex payload length")
    return _hex(value, len(value)//2)

class Trust:
    def __init__(self, evidence, pins):
        self.pins = pins
        self.initial = self.evidence(evidence, pins[2], pins[0])
        obj = parse(evidence, MAX_EVIDENCE)
        self.genesis_record = canonical(obj["genesis"])
        self.network = self.initial.network_id.hex()
        self.genesis = pins[1]
        self.vdf_suite = obj["genesis"]["vdf"]["suite"].encode("ascii")
        self.members = {r["id"]: _hex(r["public_key"], 32) for r in obj["genesis"]["validators"]}
        require(0 < len(self.members) <= 64, "validator set size")
        self.threshold = 2 * len(self.members)//3 + 1

    def evidence(self, raw, expected_id=None, expected_sha=None):
        obj = parse(raw, MAX_EVIDENCE)
        cp = decode_checkpoint(hex_blob(obj["checkpoint"], 2048))
        actual_id = cp.checkpoint_id().hex()
        if expected_id is not None:
            require(actual_id == expected_id, "checkpoint pin mismatch")
        verify_evidence(raw, expected_sha or sha256(raw).hexdigest(), self.pins[1], actual_id)
        return cp

    def request(self, anchor, nonce=None):
        return dict(schema=REQUEST_SCHEMA, network_id=self.network, genesis_id=self.genesis,
                    anchor_id=anchor.checkpoint_id().hex(), anchor_count=anchor.count,
                    nonce=(nonce or secrets.token_bytes(32)).hex())

    def check_request(self, req):
        _keys(req, "schema network_id genesis_id anchor_id anchor_count nonce")
        require(req["schema"] == REQUEST_SCHEMA and req["network_id"] == self.network and
                req["genesis_id"] == self.genesis, "foreign live request")
        _hex(req["anchor_id"], 32); _hex(req["nonce"], 32); uint64(req["anchor_count"])

    def candidate(self, obj, anchor=None, req=None):
        _keys(obj, "schema parent_checkpoint_id evidence block")
        require(obj["schema"] == CANDIDATE_SCHEMA, "unsupported finalized candidate")
        _hex(obj["parent_checkpoint_id"], 32)
        raw=hex_blob(obj["evidence"], MAX_EVIDENCE)
        require(raw==canonical(parse(raw,MAX_EVIDENCE)),"noncanonical live evidence encoding")
        cp = self.evidence(raw)
        require(cp.validator_set_version == self.initial.validator_set_version,
                "validator-set transition requires verified governance")
        if req is not None:
            self.check_request(req)
            if cp.count == req["anchor_count"]:
                require(cp.checkpoint_id().hex() == req["anchor_id"], "conflicting same-count checkpoint")
            else:
                require(cp.count == req["anchor_count"] + 1 and
                        obj["parent_checkpoint_id"] == req["anchor_id"], "noncontiguous checkpoint")
        if anchor is not None:
            require(req == self.request(anchor, _hex(req["nonce"],32)), "request not bound to retained anchor")
            if cp.count > anchor.count:
                data = hex_blob(obj["block"], MAX_BLOCK)
                block = loads(data)
                require(isinstance(block,list) and len(block)==2, "invalid canonical block")
                header, records = block
                require(isinstance(header,list) and len(header)==8 and header[0]==1 and
                        type(header[1]) is int and header[1]==cp.count and header[2]==anchor.h and
                        header[3]==anchor.block_id and header[4]==cp.h and header[5]==self.vdf_suite and
                        header[6]==cp.vdf_params_hash,
                        "block continuity proof mismatch")
                require(isinstance(records,list) and all(isinstance(r,list) and len(r)==3 for r in records),
                        "invalid canonical records")
                require(header[7]==body_root([r[1] for r in records]) and
                        block_id(header,records)==cp.block_id, "block commitment mismatch")
        return cp

    def message(self, req, candidate, validator_id):
        self.check_request(req)
        return DOMAIN + dumps([1, _hex(self.network,32), _hex(self.genesis,32),
            _hex(req["anchor_id"],32), req["anchor_count"], _hex(req["nonce"],32),
            sha256(canonical(candidate)).digest(), _hex(validator_id,32)])

    def verify_reply(self, req, reply, expected_id=None):
        _keys(reply, "schema validator_id candidate signature")
        vid=reply["validator_id"]
        require(reply["schema"]==RESPONSE_SCHEMA and vid in self.members and
                (expected_id is None or expected_id==vid), "unrecognized validator reply")
        try:
            Ed25519PublicKey.from_public_bytes(self.members[vid]).verify(
                _hex(reply["signature"],64), self.message(req,reply["candidate"],vid))
        except Exception as exc:
            raise ValueError("invalid or replayed live attestation") from exc
        return vid

    def verify_receipt(self, anchor, receipt):
        _keys(receipt, "request candidate attestations")
        req=receipt["request"]; candidate=receipt["candidate"]
        cp=self.candidate(candidate,anchor,req)
        require(isinstance(receipt["attestations"],list), "live attestations required")
        seen=set()
        for row in receipt["attestations"]:
            _keys(row,"validator_id signature")
            vid=self.verify_reply(req,dict(schema=RESPONSE_SCHEMA,candidate=candidate,**row))
            require(vid not in seen,"duplicate validator attestation")
            seen.add(vid)
        require(len(seen)>=self.threshold,"fresh quorum not reached")
        return cp

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("redirect refused")

def endpoint_url(url, loopback_test=False):
    p=urlsplit(url)
    require(p.hostname and not p.username and not p.password and not p.query and not p.fragment and
            p.path==ROUTE and p.port is not None, "explicit endpoint and port required")
    if loopback_test:
        require(p.scheme=="http" and p.hostname in ("127.0.0.1","::1"),"test endpoint must be loopback")
    else:
        require(p.scheme=="https", "TLS required for a live peer")
    return url

def collect(trust, anchor, endpoints, loopback_test=False, timeout=4):
    req=trust.request(anchor)
    require(isinstance(endpoints,dict) and set(endpoints)<=set(trust.members) and
            len(endpoints)>=trust.threshold and len(set(endpoints.values()))==len(endpoints),
            "insufficient or duplicate admitted endpoints")
    urls={vid:endpoint_url(url,loopback_test) for vid,url in endpoints.items()}
    opener=build_opener(ProxyHandler({}),NoRedirect())
    groups={}
    for vid,url in urls.items():
        try:
            q=Request(url,data=canonical(req),headers={"Content-Type":"application/json"},method="POST")
            with opener.open(q,timeout=timeout) as res:
                require(res.status==200,"live response status")
                reply=parse(res.read(MAX_MESSAGE+1))
            trust.verify_reply(req,reply,vid)
            candidate=reply["candidate"]
            trust.candidate(candidate,anchor,req)
            key=sha256(canonical(candidate)).digest()
            group=groups.setdefault(key,dict(request=req,candidate=candidate,attestations=[]))
            group["attestations"].append(dict(validator_id=vid,signature=reply["signature"]))
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
            continue
    qualified=[g for g in groups.values() if len(g["attestations"])>=trust.threshold]
    require(len(qualified)==1,"no unique fresh checkpoint quorum")
    trust.verify_receipt(anchor,qualified[0])
    return qualified[0]

class State:
    def __init__(self,directory,trust):
        self.trust=trust
        self.directory=Path(directory)
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        s=self.directory.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and
                stat.S_IMODE(s.st_mode)==0o700,"private state directory required")
        fd=os.open(self.directory/"live.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        self.lock=os.fdopen(fd,"rb+")
        try:
            st=os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and
                    stat.S_IMODE(st.st_mode)==0o600,"unsafe lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.path=self.directory/"live-checkpoints.json"
            self.record=dict(schema="hb-tep-live-checkpoint-journal-v1",pins=list(trust.pins),history=[])
            self.anchor=trust.initial
            if self.path.exists() or self.path.is_symlink():
                self.record=parse(read_regular(self.path,MAX_STATE,True),MAX_STATE)
                _keys(self.record,"schema pins history")
                require(self.record["schema"]=="hb-tep-live-checkpoint-journal-v1" and
                        self.record["pins"]==list(trust.pins) and isinstance(self.record["history"],list) and
                        len(self.record["history"])<=MAX_HISTORY,"state trust anchor mismatch")
                for receipt in self.record["history"]:
                    nxt=trust.verify_receipt(self.anchor,receipt)
                    require(nxt.count==self.anchor.count+1,"invalid retained advancement")
                    self.anchor=nxt
            else:
                atomic_write(self.path,canonical(self.record))
        except BaseException:
            self.close()
            raise

    def poll(self,endpoints,loopback_test=False):
        require(read_regular(self.path,MAX_STATE,True)==canonical(self.record),"live journal changed while running")
        receipt=collect(self.trust,self.anchor,endpoints,loopback_test)
        nxt=self.trust.verify_receipt(self.anchor,receipt)
        advanced=nxt.count>self.anchor.count
        if advanced:
            require(len(self.record["history"])<MAX_HISTORY,"checkpoint journal requires reviewed compaction")
            candidate=dict(self.record,history=self.record["history"]+[receipt])
            raw=canonical(candidate)
            require(len(raw)<=MAX_STATE,"checkpoint journal size limit")
            atomic_write(self.path,raw)
            self.record=candidate; self.anchor=nxt
        return dict(status="ok", fresh_checkpoint_quorum_verified=True,
                    network_connected=True, checkpoint_advanced=advanced,
                    checkpoint_id=self.anchor.checkpoint_id().hex(), finalized_count=self.anchor.count,
                    validators_confirmed=len(receipt["attestations"]), threshold=self.trust.threshold,
                    live_federation_verified=False, validator_active=False, production_activation=False,
                    scope="loopback_test" if loopback_test else "initial_set_checkpoint_following")
    def close(self):
        self.lock.close()

def export_finalized_candidate(trust, *, prior_evidence, prior_receipt, finalized_receipt,
                               block, qc, destination, public_export_authorized=False,
                               registry_review=None):
    """Export a native finality receipt, empty records only by default.

    A single registry commitment additionally requires a separately reviewed
    exact-candidate digest, publisher identity and matching registry bytes.
    No registry snapshot or private record is added to the export.
    """
    require(public_export_authorized is True, "explicit public export authorization required")
    require(isinstance(block, AcceptedBlock) and isinstance(qc, QuorumCertificate),
            "native accepted block and QC required")
    if registry_review is None:
        require(not block.records, "nonempty ledger records require a reviewed public-data policy")
    else:
        require(len(block.records) == 1, "review requires one registry commitment")
    old = trust.evidence(prior_evidence)
    require(old.count >= trust.initial.count and
            (old.count != trust.initial.count or old == trust.initial),
            "predecessor below or conflicts with independent trust anchor")
    prior_raw = read_regular(prior_receipt, 4096, True)
    current_raw = read_regular(finalized_receipt, 4096, True)
    require(prior_raw == old.checkpoint_id() + old.encode(), "native predecessor receipt mismatch")
    require(len(current_raw)>32, "native finalized receipt truncated")
    cp = decode_checkpoint(current_raw[32:])
    require(current_raw == cp.checkpoint_id() + cp.encode() and cp.count == old.count+1 and
            cp.block_id == block.block_id and cp.h == block.h and
            cp.quorum_certificate_digest == qc.digest(), "native finalized receipt mismatch")
    evidence = canonical(dict(schema="hb-tep-mainnet-observer-evidence-v1",
        genesis=parse(trust.genesis_record), checkpoint=cp.encode().hex(),
        qc=dict(validator_set_version=qc.validator_set_version,
                validator_set_digest=qc.validator_set_digest.hex(), network_id=qc.network_id.hex(),
                count=qc.count, block_id=qc.block_id.hex(),
                votes=[dict(id=v.validator_id.hex(), signature=v.signature.hex())
                       for v in sorted(qc.votes,key=lambda v:v.validator_id)])))
    candidate = dict(schema=CANDIDATE_SCHEMA, parent_checkpoint_id=old.checkpoint_id().hex(),
                     evidence=evidence.hex(), block=dumps([block.header,block.records]).hex())
    require(trust.candidate(candidate,old,trust.request(old)) == cp,
            "candidate differs from canonical finalized checkpoint")
    raw=canonical(candidate)
    require(len(raw)<=MAX_MESSAGE,"candidate size limit")
    if registry_review is not None:
        # Validate the exact immutable bytes about to be written. A caller
        # cannot substitute its own validator function or mutable record.
        from .ledger_discovery import check_export_review
        check_export_review(registry_review, raw, cp)
    else:
        require(not loads(bytes.fromhex(candidate["block"]))[1], "empty record export required")
    target=Path(destination)
    parent=target.parent.lstat()
    require(target.is_absolute() and target.parent.resolve()==target.parent and
            stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and
            stat.S_IMODE(parent.st_mode)==0o700,"private owner-controlled export directory required")
    require(target.name == cp.checkpoint_id().hex()+".json", "checkpoint-addressed export name required")
    # The finalizer owns its state. A concurrent advance must fail closed;
    # a publisher will independently recheck the currently finalized receipt.
    require(read_regular(prior_receipt,4096,True)==prior_raw and
            read_regular(finalized_receipt,4096,True)==current_raw,"finality changed during export")
    if target.exists() or target.is_symlink():
        require(read_regular(target,MAX_MESSAGE,True)==raw,"conflicting immutable candidate")
        return target
    fd,tmp=tempfile.mkstemp(prefix=".candidate-",dir=target.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        # Atomic no-overwrite publication; a concurrent writer is an error.
        os.link(tmp,target,follow_symlinks=False)
        dfd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        os.unlink(tmp)
    return target


class Publisher:
    """Respond only from locally persisted finality; never accepts a block or vote."""
    def __init__(self,trust,candidate_file,finalized_file,validator_id,key_file):
        self.trust=trust; self.candidate_file=Path(candidate_file); self.finalized_file=Path(finalized_file)
        self.validator_id=validator_id
        require(validator_id in trust.members,"unknown validator identity")
        self.key=Ed25519PrivateKey.from_private_bytes(read_regular(key_file,32,True))
        require(self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==trust.members[validator_id],
                "validator key does not match pinned genesis")

    def reply(self,request):
        candidate=parse(read_regular(self.candidate_file,MAX_MESSAGE))
        checkpoint=self.trust.candidate(candidate,req=request)
        # Compare with existing canonical finalizer receipt (ID + encoded cp),
        # not with data supplied by the observer.
        locally_finalized=read_regular(self.finalized_file,4096)
        require(locally_finalized==checkpoint.checkpoint_id()+checkpoint.encode(),"local finality receipt mismatch")
        return dict(schema=RESPONSE_SCHEMA,validator_id=self.validator_id,candidate=candidate,
                    signature=self.key.sign(self.trust.message(request,candidate,self.validator_id)).hex())

def server(publisher,port):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(4)
            super().setup()
        def log_message(self,*_): pass
        def do_POST(self):
            if self.path!=ROUTE:
                self.send_error(404); return
            try:
                require(self.headers.get("Transfer-Encoding") is None,"chunked request refused")
                n=int(self.headers.get("Content-Length","0"))
                require(0<n<=4096,"request size")
                body=canonical(publisher.reply(parse(self.rfile.read(n),4096)))
                require(len(body)<=MAX_MESSAGE,"response size")
            except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
                self.send_error(409,"checkpoint unavailable"); return
            self.send_response(200); self.send_header("Content-Type","application/json")
            self.send_header("Cache-Control","no-store"); self.send_header("Content-Length",str(len(body)))
            self.end_headers(); self.wfile.write(body)
    return HTTPServer(("127.0.0.1",port),Handler)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence",required=True,type=Path); p.add_argument("--evidence-sha256",required=True)
    p.add_argument("--genesis-id",required=True); p.add_argument("--checkpoint-id",required=True)
    s=p.add_subparsers(dest="operation",required=True)
    follow=s.add_parser("follow"); follow.add_argument("--endpoints",required=True,type=Path)
    follow.add_argument("--state-dir",required=True,type=Path); follow.add_argument("--network-enable",action="store_true")
    follow.add_argument("--loopback-test",action="store_true"); follow.add_argument("--interval",type=int,default=0)
    pub=s.add_parser("serve"); pub.add_argument("--candidate",required=True,type=Path)
    pub.add_argument("--finalized",required=True,type=Path); pub.add_argument("--validator-id",required=True)
    pub.add_argument("--key",required=True,type=Path); pub.add_argument("--port",required=True,type=int)
    a=p.parse_args()
    trust=Trust(read_regular(a.evidence,MAX_EVIDENCE),(a.evidence_sha256,a.genesis_id,a.checkpoint_id))
    if a.operation=="serve":
        require(1024<=a.port<=65535,"port")
        with server(Publisher(trust,a.candidate,a.finalized,a.validator_id,a.key),a.port) as http:
            http.serve_forever(poll_interval=.25)
    else:
        require(a.network_enable,"explicit network enable required")
        require(a.interval==0 or 5<=a.interval<=3600,"poll interval")
        endpoints=parse(read_regular(a.endpoints,MAX_EVIDENCE),MAX_EVIDENCE)
        state=State(a.state_dir,trust)
        try:
            while True:
                try: result=state.poll(endpoints,a.loopback_test)
                except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
                    result=dict(status="hold",fresh_checkpoint_quorum_verified=False,network_connected=False,
                                live_federation_verified=False,production_activation=False)
                print(canonical(result).decode(),flush=True)
                if not a.interval:
                    if result["status"]!="ok": raise SystemExit(2)
                    break
                time.sleep(a.interval)
        finally: state.close()

if __name__=="__main__": main()
