"""Four isolated Python peers. Only ephemeral localhost UDP and disposable test keys."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hashburst_tep import mainnet_live as live, peer_runtime as rt
from hashburst_tep.anti_equivocation import PersistentVoteLock
from hashburst_tep.checkpoint import Checkpoint, atomic_write
from hashburst_tep.federation import FinalityVote, QuorumCertificate, Validator, ValidatorSet
from hashburst_tep.network_genesis import ProductionGenesis, ConsensusParameters, VDFParameters
from hashburst_tep.peer_finality import PeerRound, Convergence, FederatedLedger
from hashburst_tep.recovery import persist_finalized

ALL = (0,1,2,3)


def wire(v):
    return [v.validator_id.hex(), v.signature.hex()]


def decode(v):
    return FinalityVote(*map(bytes.fromhex,v))


class Mesh:
    """The parent only introduces ephemeral ports and public keys."""
    def __init__(self, sock, index, info):
        self.sock, self.index = sock,index
        self.endpoints = [('127.0.0.1', row[0]) for row in info]
        self.pending = {}
        self.delivered = set()
        self.condition = threading.Condition()
        self.stop = threading.Event()
        self.dropped = False
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self._pump,daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(1)

    def _pump(self):
        while not self.stop.is_set():
            try:
                buf, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            if addr not in self.endpoints:
                continue
            label, body = live.parse(buf)
            index = self.endpoints.index(addr)
            with self.condition:
                if label == 'delivered':
                    self.delivered.add((body,index))
                else:
                    # Deliberately lose the first seed datagram on one link.
                    if self.index == 0 and index == 1 and label == 'initial' and not self.dropped:
                        self.dropped = True
                        continue
                    self.pending.setdefault(label,{}).setdefault(index,body)
                    self.sock.sendto(live.canonical(['delivered',label]),addr)
                self.condition.notify_all()

    def send(self, tag, body, receivers=ALL):
        packets = {i:live.canonical([tag,body(i) if callable(body) else body]) for i in receivers}
        with self.condition:
            for attempt in range(24):
                missing = [i for i in packets if (tag,i) not in self.delivered]
                if not missing:
                    return
                for i in missing:
                    self.sock.sendto(packets[i], self.endpoints[i])
                if self.condition.wait_for(lambda: all((tag,i) in self.delivered for i in packets),0.25):
                    return
            raise TimeoutError((self.index,tag,'delivery',missing))

    def receive(self, tag, senders=ALL):
        with self.condition:
            group = self.pending.setdefault(tag,{})
            if not self.condition.wait_for(lambda: all(i in group for i in senders),120 if tag == 'initial' else 25):
                raise TimeoutError((self.index,tag,'missing',[i for i in senders if i not in group]))
            return [group[i] for i in senders]


def seed(mesh, vals, key, root):
    """A synthetic pre-existing ledger. Never use a G4 key, G7 fixture or real node."""
    network = b'S'*32
    vs = ValidatorSet(1,vals)
    cfg = VDFParameters(b'CG-WESO-v1',1024,4096)
    genesis = ProductionGenesis(network,b'C'*32,1,vs,ConsensusParameters(2,3,30),cfg)
    shell = QuorumCertificate(1,vs.digest(),network,8,b'B'*32,())
    own = vals[mesh.index].validator_id
    mesh.send('initial',wire(FinalityVote(own,key.sign(shell.message()))))
    qc = replace(shell,votes=tuple(map(decode,mesh.receive('initial'))))
    old = Checkpoint(network,8,b'H'*32,shell.block_id,cfg.digest(),1,qc.digest())
    obj = dict(schema='hb-tep-mainnet-observer-evidence-v1',
        genesis=dict(network_id=network.hex(),chain_id=genesis.chain_id.hex(),protocol_version=1,
            validator_set_version=1,validators=[dict(id=v.validator_id.hex(),public_key=v.public_key.hex()) for v in vals],
            consensus=dict(numerator=2,denominator=3,max_clock_skew_seconds=30),
            vdf=dict(suite='CG-WESO-v1',discriminant_bits=1024,iterations=4096)),
        checkpoint=old.encode().hex(),qc=dict(validator_set_version=1,validator_set_digest=vs.digest().hex(),
            network_id=network.hex(),count=8,block_id=shell.block_id.hex(),
            votes=[dict(id=v.validator_id.hex(),signature=v.signature.hex()) for v in qc.votes]))
    raw = live.canonical(obj)
    persist_finalized(root/'prior.bin',old)
    return vs,raw,live.Trust(raw,(sha256(raw).hexdigest(),genesis.genesis_id().hex(),old.checkpoint_id().hex()))


class Subset:
    """Place an unavailable peer outside both send and receive paths."""
    def __init__(self, mesh, group):
        self.mesh, self.group = mesh, group
        self.index = group.index(mesh.index)

    def send(self, tag, body):
        payload = (lambda i:body(self.group.index(i))) if callable(body) else body
        self.mesh.send(tag,payload,self.group)

    def receive(self, tag):
        return self.mesh.receive(tag,self.group)


def first_round(mesh, vals, key, root):
    if mesh.index == 0:
        return
    local_index = mesh.index
    mesh = Subset(mesh,(1,2,3))
    from hashburst_tep import peer_bootstrap as boot
    from hashburst_tep.anti_equivocation import VoteLockKey
    from hashlib import sha3_256

    case = unittest.TestCase()
    vs = ValidatorSet(1, vals)
    genesis = ProductionGenesis(b'F'*32,b'D'*32,1,vs,ConsensusParameters(2,3,30),
                                VDFParameters(b'CG-WESO-v1',1024,4096))
    obj = dict(network_id=genesis.network_id.hex(), chain_id=genesis.chain_id.hex(),
               protocol_version=1, validator_set_version=1,
               validators=[dict(id=v.validator_id.hex(),public_key=v.public_key.hex()) for v in vals],
               consensus=dict(numerator=2,denominator=3,max_clock_skew_seconds=30),
               vdf=dict(suite='CG-WESO-v1',discriminant_bits=1024,iterations=4096))
    raw = live.canonical(obj)
    me = vals[local_index].validator_id
    def collect(tag, vote):
        mesh.send(tag, wire(vote))
        rows = list(map(decode,mesh.receive(tag)))
        return rows[mesh.index:] + rows[:mesh.index]

    mesh.send('entropy',os.urandom(32).hex())
    session = sha256(live.canonical(mesh.receive('entropy'))).digest()
    with patch.multiple(rt,G4=genesis.genesis_id().hex(),SET=vs.digest().hex()):
        from hashburst_tep import peer_adjudication as adj
        _, first = boot._prepare(raw)
        def finding(vid):
            return adj.Finding(vid,'NEVER_STARTED',sha256(b'archive'+vid).digest(),
                sha256(b'locks'+vid).digest(),sha256(b'test governance').digest(),True,True)

        with patch.object(adj,'CANDIDATE',first.block.block_id.hex()):
            from hashburst_tep.peer_signer import FirstSigner
            path = root/'first-locks'
            public = vals[local_index].public_key
            def connect(pub=public, guard=lambda s,f:s==session and f==finding(me)):
                return FirstSigner(raw,session,finding(me),pub,key.sign,PersistentVoteLock(path),guard)
            with case.assertRaisesRegex(ValueError,'binding'):
                connect(bytes(32))
            with case.assertRaisesRegex(ValueError,'writer'):
                connect(guard=lambda *_:False).history()
            signer = connect()
            signatures = collect('history',signer.history())
            reports = [(finding(sig.validator_id),sig) for sig in signatures]
            status,review = adj.adjudicate(raw,session,reports)
            case.assertEqual(status,'REVIEW_QUORUM')
            with case.assertRaisesRegex(ValueError,'history quorum'):
                adj.adjudicate(raw,session,reports[:2])
            with case.assertRaisesRegex(ValueError,'duplicate'):
                adj.adjudicate(raw,session,reports[:3]+reports[:1])
            with case.assertRaises(InvalidSignature):
                adj.adjudicate(raw,b'Z'*32,reports)
            for change, expected in [
                    (dict(history='UNKNOWN'),'HOLD'), (dict(locks_clear=False),'HOLD'),
                    (dict(rule_accepted=False),'HOLD'), (dict(governance_digest=b'G'*32),'HOLD'),
                    (dict(history='EXISTING'),'RECOVERY_REQUIRED')]:
                changed = replace(finding(me),**change)
                signed = FinalityVote(me,key.sign(changed.message(session)))
                altered = [(changed,signed) if r.validator == me else (r,s) for r,s in reports]
                case.assertEqual(adj.adjudicate(raw,session,altered),(expected,None))
                with case.assertRaisesRegex(ValueError,expected):
                    signer.intent(altered)
        args = (raw,session,review)
        with case.assertRaisesRegex(ValueError,'profile'):
            boot.intent(live.canonical(dict(obj,chain_id='00'*32)),session,review)
        with case.assertRaisesRegex(ValueError,'review'):
            boot.intent(raw,session,None)
        with patch.object(adj,'CANDIDATE',first.block.block_id.hex()):
            with case.assertRaisesRegex(ValueError,'history quorum'):
                signer.intent(reports[:2])
            declarations = collect('first-intent',signer.intent(reports))
        with case.assertRaisesRegex(ValueError,'distinct'):
            boot.proposal(*args,declarations[:2])
        with case.assertRaises(InvalidSignature):
            boot.proposal(raw,b'R'*32,review,declarations)
        message = boot.proposal(*args,declarations)
        path = root/'first-locks'
        lock = VoteLockKey(genesis.network_id,1,1,me)
        with patch.object(adj,'CANDIDATE',first.block.block_id.hex()):
            signer = connect()
            with case.assertRaisesRegex(ValueError,'distinct'):
                signer.vote(reports,declarations[:2])
            votes = collect('first-native',signer.vote(reports,declarations))
            case.assertEqual(signer.vote(reports,declarations),next(v for v in votes if v.validator_id==me))
        case.assertEqual(PersistentVoteLock(path).locked_digest(lock),sha3_256(message).digest())
        with case.assertRaisesRegex(ValueError,'equivocation'):
            PersistentVoteLock(path).authorize(lock,b'X'*32)
        with case.assertRaisesRegex(ValueError,'distinct'):
            boot.confirmation(*args,declarations,votes[:2])
        with case.assertRaises(InvalidSignature):
            boot.confirmation(*args,declarations,declarations)
        ack = boot.confirmation(*args,declarations,votes)
        with patch.object(adj,'CANDIDATE',first.block.block_id.hex()):
            with case.assertRaisesRegex(ValueError,'distinct'):
                signer.confirm(reports,declarations,votes[:2])
            acks = collect('first-ack',signer.confirm(reports,declarations,votes))
        with case.assertRaisesRegex(ValueError,'distinct'):
            boot.verify_first(*args,declarations,votes,acks[:3]+acks[:1])
        with case.assertRaises(InvalidSignature):
            boot.verify_first(*args,declarations,votes,votes)
        evidence,receipt = boot.verify_first(*args,declarations,votes,acks)
        prior = root/'first.bin'
        atomic_write(prior,receipt)
        trust = rt.local_g4(evidence,sha256(evidence).hexdigest(),receipt[:32].hex(),prior)
        case.assertEqual(trust.initial.count,1)
        directory = root/'first-journal'
        directory.mkdir(mode=0o700)
        for _ in range(2):
            ledger = FederatedLedger(directory,trust,evidence,prior,expected_head=receipt[:32])
            try:
                case.assertEqual(ledger.prepare().block.header[1],2)
            finally:
                ledger.close()
        with patch.object(adj,'CANDIDATE',first.block.block_id.hex()):
            check = adj.FirstReadback(raw,session,reports,declarations,votes,acks)
            ledger = FederatedLedger(directory,trust,evidence,prior,expected_head=receipt[:32])
            try:
                mesh.send('reopen-request',check.nonce.hex())
                requests = mesh.receive('reopen-request')
                mesh.send('reopen-reply',lambda i:wire(FinalityVote(me,
                    key.sign(check.message(bytes.fromhex(requests[i]),ledger)))))
                replies = list(map(decode,mesh.receive('reopen-reply')))
                result = check.verify(ledger,replies)
                case.assertEqual(result['peers'],3)
                case.assertFalse(result['activation'] or result['admission_151'])
                with case.assertRaisesRegex(ValueError,'closed'):
                    check.verify(ledger,replies)
                atomic_write(prior,receipt[:-1])
                with case.assertRaisesRegex(ValueError,'mismatch'):
                    check.message(check.nonce,ledger)
                atomic_write(prior,receipt)
            finally:
                ledger.close()
        mesh.send('first-readback',sha256(receipt+evidence).hexdigest())
        case.assertEqual(len(set(mesh.receive('first-readback'))),1)


def worker(index):
    case=unittest.TestCase()
    with ExitStack() as stack:
        root=Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        os.umask(0o077)
        sock=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        sock.bind(('127.0.0.1',0))
        key=Ed25519PrivateKey.generate()
        atomic_write(root/'ephemeral',key.private_bytes_raw())
        print(json.dumps([sock.getsockname()[1],key.public_key().public_bytes_raw().hex()]),flush=True)
        info=json.loads(input())
        mesh=Mesh(sock,index,info)
        vals=tuple(Validator(bytes([i+1])*32,bytes.fromhex(row[1])) for i,row in enumerate(info))
        stack.callback(mesh.close)
        first_round(mesh,vals,key,root)
        vs,raw,trust=seed(mesh,vals,key,root)
        if index == 0:
            case.assertTrue(mesh.dropped)
        stack.enter_context(patch.object(rt,'G4',trust.genesis))
        stack.enter_context(patch.object(rt,'SET',vs.digest().hex()))
        directory=root/'local'
        directory.mkdir(mode=0o700)
        def reopen(head):
            ledger=FederatedLedger(directory,trust,raw,root/'prior.bin',expected_head=head)
            stack.callback(ledger.close)
            return ledger
        ledger=reopen(trust.initial.checkpoint_id())
        identity=vals[index].validator_id
        locks=PersistentVoteLock(root/'votes.json')
        history=[]
        for height in (9,10):
            tag=str(height)
            parent=ledger.anchor
            rnd=PeerRound(ledger)
            own=(identity,locks,key.sign)
            if height == 9:
                side=(0,1) if index<2 else (2,3)
                vote=rnd.vote(*own)
                mesh.send('split',wire(vote),side)
                half=list(map(decode,mesh.receive('split',side)))
                with case.assertRaises(ValueError):
                    rnd.acknowledge(half,*own)
                with case.assertRaises(ValueError):
                    rnd.finalize(half,[])
                case.assertEqual(ledger.anchor,parent)
                case.assertFalse((directory/('%020d'%height)).exists())
                ledger.close()
                ledger=reopen(parent.checkpoint_id())
                locks=PersistentVoteLock(root/'votes.json')
                own=(identity,locks,key.sign)
                rnd=PeerRound(ledger)
                case.assertEqual(vote,rnd.vote(*own))
            active=(0,1,2) if height==9 else ALL
            if index in active:
                mesh.send(tag+'vote',wire(rnd.vote(*own)),active)
                votes=list(map(decode,mesh.receive(tag+'vote',active)))
                chosen=votes[:3] if height==9 else votes[1:]
                ack=rnd.acknowledge(chosen,*own)
                if height==10:
                    with case.assertRaisesRegex(ValueError,'equivocation'):
                        rnd.acknowledge(votes[:3],*own)
                mesh.send(tag+'ack',wire(ack),active)
                acks=list(map(decode,mesh.receive(tag+'ack',active)))
                if height==10:
                    with case.assertRaises(InvalidSignature):
                        rnd.finalize(votes[:3],acks)
            else:
                # The fourth peer gets the exact certificate only after the others persisted.
                bundles=mesh.receive('catchup',active)
                case.assertEqual(bundles[0],bundles[1])
                case.assertEqual(bundles[1],bundles[2])
                chosen,acks=[list(map(decode,rows)) for rows in bundles[0]]
            with case.assertRaises(ValueError):
                rnd.finalize(chosen,acks[:2])
            with case.assertRaises(ValueError):
                rnd.finalize(chosen,[acks[0]]*3)
            cp,_=rnd.finalize(chosen,acks)
            with case.assertRaisesRegex(ValueError,'stale'):
                rnd.finalize(chosen,acks)
            ledger.close()
            ledger=reopen(cp.checkpoint_id())
            if height==9 and index in active:
                mesh.send('catchup',[list(map(wire,chosen)),list(map(wire,acks))],(3,))
            convergence=Convergence(ledger,parent)
            publisher=live.Publisher(trust,ledger.receipt.parent/'candidate.json',ledger.receipt,
                                     identity.hex(),root/'ephemeral')
            mesh.send(tag+'request',convergence.request())
            requests=mesh.receive(tag+'request')
            mesh.send(tag+'answer',lambda i:publisher.reply(requests[i]))
            replies=mesh.receive(tag+'answer')
            with case.assertRaises(ValueError):
                convergence.verify(replies[:2])
            with case.assertRaises(ValueError):
                convergence.verify(replies[:3]+[replies[0]])
            with case.assertRaises(ValueError):
                Convergence(ledger,parent).verify(replies)
            expired=Convergence(ledger,parent)
            expired.started=time.monotonic()-31
            with case.assertRaisesRegex(ValueError,'expired'):
                expired.verify(replies)
            result=convergence.verify(replies)
            case.assertEqual(result['count'],height)
            with case.assertRaises(ValueError):
                convergence.verify(replies)
            history.append(result)
        proof=ledger.receipt.parent/'confirmations.bin'
        ledger.close()
        saved=proof.read_bytes()
        proof.unlink()
        with case.assertRaisesRegex(ValueError, 'membership mismatch'):
            rt.PeerLedger(directory,trust,raw,root/'prior.bin',expected_head=cp.checkpoint_id())
        with case.assertRaises(FileNotFoundError):
            reopen(cp.checkpoint_id())
        altered=bytearray(saved)
        altered[-1]^=1
        atomic_write(proof,bytes(altered))
        with case.assertRaises(InvalidSignature):
            reopen(cp.checkpoint_id())
        atomic_write(proof,saved)
        case.assertEqual(reopen(cp.checkpoint_id()).anchor,cp)
        # A different peer leaves before repair and remains unavailable.
        if index == 3:
            print(json.dumps(history),flush=True)
            return
        mesh = Subset(mesh,(0,1,2))
        from hashburst_tep.peer_recovery import Segment
        from hashburst_tep.peer_resumption import Resumption

        def exchange(request):
            mesh.send('recover',request)
            requests=mesh.receive('recover')
            mesh.send('proof',lambda i:publisher.reply(requests[i]))
            return mesh.receive('proof')

        retained=(cp.count,cp.checkpoint_id())
        from hashburst_tep.peer_continuity import Repair, Retained
        prior=(root/'prior.bin').read_bytes()
        pins=Retained(trust.pins[0],trust.pins[2],sha256(prior).digest(),*retained)
        repair=Repair(raw,pins)
        mesh.send('pin-request',repair.nonce.hex())
        requests=mesh.receive('pin-request')
        mesh.send('pin-response',lambda i:wire(FinalityVote(identity,
                  key.sign(repair.message(bytes.fromhex(requests[i]))))))
        attestations=list(map(decode,mesh.receive('pin-response')))
        # Each peer contributes one of the two heights. Copies overlap.
        h=9+index%2
        part=Segment.read(directory/('%020d'%h))
        mesh.send('fragment',[h,part.candidate.hex(),part.receipt.hex(),part.confirmations.hex()])
        fragments=[(n,Segment(*map(bytes.fromhex,fields)))
                   for n,*fields in mesh.receive('fragment')]
        opts=dict(original_receipt=prior,fragments=fragments,exchange=exchange)
        with case.assertRaises(InvalidSignature):
            Repair(raw,pins).restore(root,replies=attestations,**opts)
        copy=repair.restore(root,replies=attestations,**opts)
        with case.assertRaisesRegex(ValueError,'closed'):
            repair.restore(root,replies=attestations,**opts)
        directory=copy/'journal'
        ledger=reopen(retained[1])
        path=root/'votes.json'
        digest=sha256(path.read_bytes()).digest()

        def start(head=retained,pin=digest):
            return Resumption(ledger,head,identity,path,pin,key.sign)

        with case.assertRaisesRegex(ValueError,'head'):
            start((10,b'X'*32))
        with case.assertRaisesRegex(ValueError,'locks'):
            start(pin=b'X'*32)
        expired=start()
        expired.started-=31
        with case.assertRaisesRegex(ValueError,'expired'):
            expired.answer(expired.nonce)
        resume=start()
        mesh.send('challenge',resume.nonce.hex())
        challenges=mesh.receive('challenge')
        mesh.send('readiness',lambda i:wire(resume.answer(bytes.fromhex(challenges[i]))))
        answers=list(map(decode,mesh.receive('readiness')))
        with case.assertRaisesRegex(ValueError,'distinct'):
            resume.vote(answers[:3]+answers[:1])
        with case.assertRaises(InvalidSignature):
            start().vote(answers)
        case.assertEqual(sha256(path.read_bytes()).digest(),digest)
        vote=resume.vote(answers)
        with case.assertRaisesRegex(ValueError,'closed'):
            resume.vote(answers)
        mesh.send('resume-vote',wire(vote))
        votes=list(map(decode,mesh.receive('resume-vote')))
        with case.assertRaisesRegex(ValueError,'distinct'):
            resume.acknowledge(votes[:2])
        with case.assertRaises(InvalidSignature):
            resume.acknowledge(answers)
        ack=resume.acknowledge(votes[index:]+votes[:index])
        mesh.send('resume-ack',wire(ack))
        acks=list(map(decode,mesh.receive('resume-ack')))
        successor,_=resume.finalize(acks[:3])
        with case.assertRaisesRegex(ValueError,'closed'):
            resume.finalize(acks)
        ledger.close()
        ledger=reopen(successor.checkpoint_id())
        check=Convergence(ledger,cp)
        publisher=live.Publisher(trust,ledger.receipt.parent/'candidate.json',ledger.receipt,
                                 identity.hex(),root/'ephemeral')
        mesh.send('post',check.request())
        requests=mesh.receive('post')
        mesh.send('post-reply',lambda i:publisher.reply(requests[i]))
        result=check.verify(mesh.receive('post-reply'))
        case.assertEqual(result['count'],11)
        case.assertEqual(result['predecessor'],retained[1].hex())
        case.assertFalse((root/'local'/('%020d'%11)).exists())
        history.append(result)
        print(json.dumps(history),flush=True)


class PeerMeshTests(unittest.TestCase):
    def test_partition_catchup_restart_and_four_peer_finality(self):
        with ExitStack() as stack:
            peers=[]
            for index in ALL:
                proc=subprocess.Popen([sys.executable,'-B',str(Path(__file__).resolve()),'--worker',str(index)],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                stack.enter_context(proc)
                stack.callback(proc.kill)
                peers.append(proc)
            info=[json.loads(p.stdout.readline()) for p in peers]
            self.assertEqual(len({k for _,k in info}),4)
            for proc in peers:
                proc.stdin.write(json.dumps(info)+'\n')
                proc.stdin.flush()
            logs=[proc.communicate(timeout=180) for proc in peers]
            failures=[(i,err) for i,(_,err) in enumerate(logs) if peers[i].returncode]
            self.assertFalse(failures, failures)
            results=[json.loads(out) for out,_ in logs]
            for history in results:
                self.assertEqual(history,results[0][:len(history)])
                self.assertEqual(history[1]['predecessor'],history[0]['checkpoint'])
                self.assertEqual(len(history[1]['validators']),4)
            self.assertEqual(list(map(len,results)),[3,3,3,2])
            self.assertEqual(len(results[0][-1]['validators']),3)
            print('R7C12_FIRST_WITHOUT_PEER_0=PASS RESUME_WITHOUT_PEER_3=PASS SPLIT_2_2=BLOCKED')
            print('R7C11_ISOLATED_REVIEW=3/4 SIGNED_READBACK=3/4 PRODUCTION=UNVERIFIED ADMISSION_151=NO')
            print('R7C10_ISOLATED_FIRST=1 NATIVE_QC=3/4 RECEIPT=3/4 REOPEN=3/4 PRODUCTION=UNVERIFIED')
            print('R7C9_G4_PROFILE_TEST=3/4 DISTRIBUTED_SEGMENTS=2 RETAINED_HEAD=3/4 PRODUCTION=UNVERIFIED')
            print('R7C8_ISOLATED_RECOVERY=3/4 READINESS=3/4 FIRST_SUCCESSOR=11 REOPEN_MATCH=3/4 PRODUCTION=UNVERIFIED')
            print('R7C6_ISOLATED_UDP_PEERS=4 LOSS_RECOVERED=1 SPLIT_2_2=BLOCKED QC=3/4 REJOIN=1 '
                  'REOPENED=4/4 SUCCESSORS=2 MATCH=4/4 PRODUCTION=UNVERIFIED',flush=True)


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--worker':
        worker(int(sys.argv[2]))
    else:
        unittest.main()
