"""Fresh quorum over real loopback sockets with synthetic keys, never production."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import socket
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from hashburst_tep import mainnet_live as live
from hashburst_tep.block import AcceptedBlock
from hashburst_tep.checkpoint import Checkpoint
from hashburst_tep.finalizer import finalize_verified_block
from hashburst_tep.recovery import persist_finalized
from hashburst_tep.encoding import dumps, loads
from hashburst_tep.enrollment import EnrollmentCertificate, sign_certificate
from hashburst_tep.federation import Validator, ValidatorSet, QuorumCertificate, FinalityVote
from hashburst_tep.federation_admission import FederationAdmission
from hashburst_tep.governance import GovernanceMember, GovernanceState, ACTIVE
from hashburst_tep.ledger import block_id
from hashburst_tep.network_genesis import ProductionGenesis, ConsensusParameters, VDFParameters
from hashburst_tep.records import body_root

def pub(key): return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

class LiveTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.keys=[Ed25519PrivateKey.generate() for _ in range(4)]
        self.vs=ValidatorSet(1,tuple(Validator(bytes([n+1])*32,pub(key)) for n,key in enumerate(self.keys)))
        self.genesis=ProductionGenesis(b"N"*32,b"C"*32,1,self.vs,ConsensusParameters(2,3,30),
                                       VDFParameters(b"CG-WESO-v1",1024,4096))
        self.old,self.old_raw=self.evidence(8,b"H"*32,b"B"*32)
        self.trust=live.Trust(self.old_raw,(sha256(self.old_raw).hexdigest(),
                        self.genesis.genesis_id().hex(),self.old.checkpoint_id().hex()))
        header=[1,9,self.old.h,self.old.block_id,b"I"*32,self.genesis.vdf.suite,
                self.genesis.vdf.digest(),body_root([])]
        self.new,self.new_raw=self.evidence(9,header[4],block_id(header,[]))
        self.candidate=dict(schema=live.CANDIDATE_SCHEMA,parent_checkpoint_id=self.old.checkpoint_id().hex(),
                            evidence=self.new_raw.hex(),block=dumps([header,[]]).hex())

    def evidence(self,count,h,bid):
        g=self.genesis; vs=self.vs
        unsigned=QuorumCertificate(vs.version,vs.digest(),g.network_id,count,bid,())
        qc=replace(unsigned,votes=tuple(FinalityVote(v.validator_id,key.sign(unsigned.message()))
                    for v,key in zip(vs.validators[:3],self.keys[:3])))
        cp=Checkpoint(g.network_id,count,h,bid,g.vdf.digest(),vs.version,qc.digest())
        obj=dict(schema="hb-tep-mainnet-observer-evidence-v1",genesis=dict(network_id=g.network_id.hex(),
                chain_id=g.chain_id.hex(),protocol_version=g.protocol_version,validator_set_version=vs.version,
                validators=[dict(id=v.validator_id.hex(),public_key=v.public_key.hex()) for v in vs.validators],
                consensus=dict(numerator=2,denominator=3,max_clock_skew_seconds=30),
                vdf=dict(suite="CG-WESO-v1",discriminant_bits=1024,iterations=4096)),
                checkpoint=cp.encode().hex(),qc=dict(validator_set_version=vs.version,
                validator_set_digest=vs.digest().hex(),network_id=g.network_id.hex(),count=count,block_id=bid.hex(),
                votes=[dict(id=v.validator_id.hex(),signature=v.signature.hex()) for v in qc.votes]))
        return cp,live.canonical(obj)

    def servers(self,stack,count=4,candidate=None,checkpoint=None):
        endpoints={}
        cand=self.root/"candidate.json"; cand.write_bytes(live.canonical(candidate or self.candidate))
        cp=checkpoint or self.new
        fin=self.root/"finalized.bin"; fin.write_bytes(cp.checkpoint_id()+cp.encode())
        for n in range(count):
            key=self.root/f"key-{n}"; key.write_bytes(self.keys[n].private_bytes(
                Encoding.Raw,PrivateFormat.Raw,NoEncryption())); key.chmod(0o600)
            vid=self.vs.validators[n].validator_id.hex()
            host=live.server(live.Publisher(self.trust,cand,fin,vid,key),0)
            thread=threading.Thread(target=host.serve_forever,args=(.02,),daemon=True); thread.start()
            def close(server=host,t=thread):
                server.shutdown(); server.server_close(); t.join(2)
            stack.callback(close)
            endpoints[vid]=f"http://127.0.0.1:{host.server_address[1]}{live.ROUTE}"
        return endpoints

    def test_real_network_quorum_restart_and_idempotence(self):
        state_dir=self.root/"state"
        with ExitStack() as stack:
            endpoints=self.servers(stack)
            state=live.State(state_dir,self.trust)
            try:
                result=state.poll(endpoints,True)
                self.assertTrue(result["fresh_checkpoint_quorum_verified"])
                self.assertTrue(result["checkpoint_advanced"])
                self.assertEqual(result["finalized_count"],9)
                self.assertEqual(result["validators_confirmed"],4)
                self.assertFalse(result["live_federation_verified"])
                with self.assertRaises(BlockingIOError): live.State(state_dir,self.trust)
            finally: state.close()
            before=(state_dir/"live-checkpoints.json").read_bytes()
            state=live.State(state_dir,self.trust)
            try:
                self.assertEqual(state.anchor,self.new)
                again=state.poll(endpoints,True)
                self.assertFalse(again["checkpoint_advanced"])
                self.assertEqual(before,(state_dir/"live-checkpoints.json").read_bytes())
            finally: state.close()

    def test_partition_cannot_advance(self):
        with ExitStack() as stack:
            endpoints=self.servers(stack,2)
            # Retain two configured but unreachable endpoints to model a partition.
            for n in (2,3):
                sock=stack.enter_context(socket.socket())
                sock.bind(("127.0.0.1",0))
                endpoints[self.vs.validators[n].validator_id.hex()]=f"http://127.0.0.1:{sock.getsockname()[1]}{live.ROUTE}"
            state=live.State(self.root/"state",self.trust)
            try:
                before=state.path.read_bytes()
                with self.assertRaisesRegex(ValueError,"no unique fresh"): state.poll(endpoints,True)
                self.assertEqual(state.anchor,self.old); self.assertEqual(state.path.read_bytes(),before)
            finally: state.close()

    def test_replay_duplicate_and_wrong_block(self):
        req=self.trust.request(self.old,b"a"*32)
        reply=dict(schema=live.RESPONSE_SCHEMA,validator_id=self.vs.validators[0].validator_id.hex(),
                   candidate=self.candidate)
        reply["signature"]=self.keys[0].sign(self.trust.message(req,self.candidate,reply["validator_id"])).hex()
        self.trust.verify_reply(req,reply)
        with self.assertRaisesRegex(ValueError,"replayed"): self.trust.verify_reply(self.trust.request(self.old,b"b"*32),reply)
        row={k:reply[k] for k in ("validator_id","signature")}
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.trust.verify_receipt(self.old,dict(request=req,candidate=self.candidate,attestations=[row]*3))
        bad=dict(self.candidate,block=dumps([[1,9,b"X"*32,self.old.block_id,self.new.h,
                                      self.genesis.vdf.suite,self.genesis.vdf.digest(),body_root([])],[]]).hex())
        with self.assertRaisesRegex(ValueError,"continuity"):
            self.trust.candidate(bad,self.old,req)

    def test_qc_does_not_authorize_mutated_checkpoint(self):
        cp=replace(self.new,h=b"X"*32)
        obj=json.loads(self.new_raw); obj["checkpoint"]=cp.encode().hex()
        candidate=dict(self.candidate,evidence=live.canonical(obj).hex())
        # QC still authenticates the block ID, not changed h. Live continuity rejects.
        with self.assertRaisesRegex(ValueError,"continuity"):
            self.trust.candidate(candidate,self.old,self.trust.request(self.old))

    def test_foreign_transport_invalid_endpoints_and_publisher_mismatch(self):
        for url in ("http://example.invalid:443"+live.ROUTE,
                    "https://example.invalid:443/other","https://u@example.invalid:443"+live.ROUTE):
            with self.assertRaises(ValueError): live.endpoint_url(url)
        with self.assertRaises(ValueError): live.endpoint_url("http://example.invalid:80"+live.ROUTE,True)
        with ExitStack() as stack:
            endpoints=self.servers(stack)
            (self.root/"finalized.bin").write_bytes(b"not finalized")
            with self.assertRaisesRegex(ValueError,"no unique fresh"):
                live.collect(self.trust,self.old,endpoints,True)

    def test_changed_journal_refused_before_network(self):
        state=live.State(self.root/"state",self.trust)
        try:
            state.path.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError,"journal changed"): state.poll({},True)
        finally: state.close()
        with self.assertRaises(ValueError): live.State(self.root/"state",self.trust)

    def native_export_inputs(self):
        header,records=loads(bytes.fromhex(self.candidate["block"]))
        block=AcceptedBlock(tuple(header),tuple(records),b"synthetic-proof",self.new.block_id,self.new.h)
        unsigned=QuorumCertificate(self.vs.version,self.vs.digest(),self.genesis.network_id,
                                   self.new.count,self.new.block_id,())
        qc=replace(unsigned,votes=tuple(FinalityVote(v.validator_id,key.sign(unsigned.message()))
                      for v,key in zip(self.vs.validators[:3],self.keys[:3])))
        prior=self.root/"prior.bin"; fin=self.root/"native-finality.bin"
        persist_finalized(prior,self.old)
        receipt=finalize_verified_block(fin,network_id=self.genesis.network_id,block=block,
                              vdf_params_hash=self.genesis.vdf.digest(),validator_set=self.vs,qc=qc)
        self.assertEqual(receipt.checkpoint,self.new)
        return dict(prior_evidence=self.old_raw,prior_receipt=prior,finalized_receipt=fin,
                    block=block,qc=qc,destination=self.root/(self.new.checkpoint_id().hex()+".json"),
                    public_export_authorized=True)

    def test_native_finalizer_export_to_publisher(self):
        args=self.native_export_inputs()
        original=args["finalized_receipt"].read_bytes()
        path=live.export_finalized_candidate(self.trust,**args)
        self.assertEqual(path.read_bytes(),live.canonical(self.candidate))
        inode=path.stat().st_ino
        self.assertEqual(live.export_finalized_candidate(self.trust,**args),path)
        self.assertEqual(path.stat().st_ino,inode)
        self.assertEqual(args["finalized_receipt"].read_bytes(),original)
        key=self.root/"key"; key.write_bytes(self.keys[0].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())); key.chmod(0o600)
        vid=self.vs.validators[0].validator_id.hex()
        publisher=live.Publisher(self.trust,path,args["finalized_receipt"],vid,key)
        req=self.trust.request(self.old)
        reply=publisher.reply(req)
        self.assertEqual(self.trust.verify_reply(req,reply),vid)
        self.assertEqual(self.trust.candidate(reply["candidate"],self.old,req),self.new)

    def test_native_finalizer_export_negative_and_conflict(self):
        args=self.native_export_inputs()
        for overrides in (dict(public_export_authorized=False),
                          dict(public_export_authorized=1),
                          dict(block=replace(args["block"],records=((b"private",b"x"*32,b"secret"),))),
                          dict(qc=replace(args["qc"],votes=())),
                          dict(prior_receipt=args["finalized_receipt"]),
                          dict(destination=self.root/"not-content-addressed.json")):
            with self.assertRaises((ValueError,TypeError)):
                live.export_finalized_candidate(self.trust,**dict(args,**overrides))
            self.assertFalse(args["destination"].exists())
        args["destination"].write_bytes(b"other"); args["destination"].chmod(0o600)
        with self.assertRaisesRegex(ValueError,"conflicting immutable"):
            live.export_finalized_candidate(self.trust,**args)
        self.assertEqual(args["destination"].read_bytes(),b"other")

    def test_admission_fails_closed_for_invalid_certificate(self):
        controller=Ed25519PrivateKey.generate()
        validator=self.vs.validators[0]
        state=GovernanceState(b"F"*32,1,(GovernanceMember(validator.validator_id,validator.public_key,ACTIVE),))
        cert=EnrollmentCertificate(1,1,self.genesis.network_id,validator.validator_id,validator.public_key,
                                   "node",10,100,b"C"*32)
        cert=sign_certificate(cert,controller)
        admission=FederationAdmission(self.genesis.network_id,self.genesis.genesis_id(),state,pub(controller),50)
        self.assertTrue(admission.admit(validator.validator_id,validator.public_key,cert,self.genesis.genesis_id()))
        for invalid in (replace(cert,signature=b"z"*64),replace(cert,not_after=20),
                        sign_certificate(replace(cert,network_id=b"x"*32),controller)):
            with self.assertRaises(ValueError):
                admission.admit(validator.validator_id,validator.public_key,invalid,self.genesis.genesis_id())
        with self.assertRaises(ValueError):
            replace(admission,now=100).admit(validator.validator_id,validator.public_key,cert,self.genesis.genesis_id())

if __name__=="__main__": unittest.main()
