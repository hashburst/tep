"""One systemd Unix socket connection per local G4 first-finality request."""
import fcntl
import os
import stat
import sys
import time
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import mainnet_live as live, peer_adjudication as adj, peer_bootstrap as boot
from . import peer_runtime as rt
from .anti_equivocation import PersistentVoteLock
from .checkpoint import atomic_write
from .federation import FinalityVote
from .peer_finality import FederatedLedger
from .peer_signer import FirstSigner

need = live.require
LIMIT = 32768


def binary(s, size=32):
    b = bytes.fromhex(s)
    need(len(b) == size and b.hex() == s and any(b), 'hex')
    return b


def finding(obj):
    return adj.Finding(**{k: binary(v) if k == 'validator' or k.endswith('_digest') else v
                          for k, v in obj.items()})


def votes(rows):
    need(type(rows) is list and 3 <= len(rows) <= 4, 'quorum')
    return tuple(FinalityVote(binary(i), binary(s, 64)) for i, s in rows)


def private(path):
    return live.read_regular(path, 1048576, True)


def handle(root, genesis, key, policy, request):
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(fd)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'store')
        return dispatch(root, genesis, key, policy, live.parse(request, LIMIT))
    finally:
        os.close(fd)


def dispatch(root, raw, key, policy, req):
    op = req['op']
    nonce = binary(req.pop('nonce')) if op == 'commit' else None
    phases = ('history', 'intent', 'vote', 'confirm', 'commit')
    fields = ('reports', 'declarations', 'votes', 'confirmations')
    need(set(req) == {'op', 'session', *fields[:phases.index(op)]}, 'operation')
    session = binary(req['session'])
    initial = policy()
    cfg = live.parse(initial, 4096)
    need(set(cfg) == {'session','candidate','finding','expires'} and
         cfg['session'] == session.hex() and cfg['candidate'] == adj.CANDIDATE and
         type(cfg['expires']) is int, 'policy')
    row = finding(cfg['finding'])
    path = root/'votes.json'
    head = root/'retained.json'
    retained = private(head)
    def guard(s, f):
        return (s == session and f == row and policy() == initial and
                time.time() < cfg['expires'] and private(head) == retained and
                os.stat(path, follow_symlinks=False).st_nlink == 1 and
                retained == live.canonical(dict(policy=sha256(initial).hexdigest(),
                                                locks=sha256(private(path)).hexdigest())))
    need(guard(session, row), 'lease')
    store = live.parse(private(path), 1048576)
    need(set(store) == {'schema','locks'} and type(store['locks']) is dict, 'store')
    for k, v in store['locks'].items():
        binary(k)
        binary(v)
    locks = PersistentVoteLock(path)

    def emit(msg):
        nonlocal retained
        updated = live.canonical(dict(policy=sha256(initial).hexdigest(),
                                      locks=sha256(private(path)).hexdigest()))
        need(private(head) == retained, 'retention changed')
        if updated != retained:
            atomic_write(head, updated)
            retained = updated
        need(guard(session, row), 'lease lost')
        return key.sign(msg)

    signer = FirstSigner(raw, session, row, key.public_key().public_bytes_raw(), emit, locks, guard)
    if op == 'history':
        need(sha256(private(path)).digest() == row.lock_digest, 'review not current')
        result = signer.history()
        return dict(finding=cfg['finding'], signature=result.signature.hex())
    reports = req['reports']
    need(type(reports) is list and 3 <= len(reports) <= 4, 'reports')
    signed = votes([[r['finding']['validator'], r['signature']] for r in reports])
    args = [tuple((finding(r['finding']), v) for r, v in zip(reports, signed))]
    args.extend(votes(req[f]) for f in fields[1:] if f in req)
    if op != 'commit':
        result = getattr(signer, op)(*args)
        return [result.validator_id.hex(), result.signature.hex()]
    reports, declarations, ballots, confirmations = args
    _, _, digest = signer._args(reports)
    signer._require_lock(boot.confirmation(raw, session, digest, declarations, ballots), boot.CONFIRM)
    evidence, receipt = boot.verify_first(raw, session, digest, declarations, ballots, confirmations)
    need(guard(session, row), 'lease lost')
    prior = root/'first.bin'
    for dest, data in ((root/'transcript.json', live.canonical(req)),
                       (root/'evidence.bin', evidence), (prior, receipt)):
        if not os.path.lexists(dest):
            atomic_write(dest, data)
        need(private(dest) == data, 'conflicting receipt')
    trust = rt.local_g4(evidence, sha256(evidence).hexdigest(), receipt[:32].hex(), prior)
    directory = root/'first-journal'
    directory.mkdir(mode=0o700, exist_ok=True)
    need(not directory.is_symlink(), 'journal')
    check = adj.FirstReadback(raw, session, reports, declarations, ballots, confirmations)
    for attempt in range(2):
        ledger = FederatedLedger(directory, trust, evidence, prior, expected_head=receipt[:32])
        try:
            need(ledger.anchor.count == 1 and ledger.anchor.checkpoint_id() == receipt[:32], 'reopen')
            if attempt:
                signature = emit(check.message(nonce, ledger))
        finally:
            ledger.close()
    return dict(local_reopened=receipt[:32].hex(), evidence_sha256=sha256(evidence).hexdigest(),
                readback=[row.validator.hex(), signature.hex()], admission_151=False)


def main():
    os.umask(0o077)
    try:
        request = sys.stdin.buffer.readline(LIMIT + 1)
        need(request.endswith(b'\n'), 'frame')
        def policy():
            p = Path('/etc/hb-g4/review.json')
            st = p.lstat()
            need(st.st_uid == 0 and not st.st_mode & 0o022, 'review ownership')
            return live.read_regular(p, 4096)
        credential = Path(os.environ['CREDENTIALS_DIRECTORY'])/'identity'
        key = Ed25519PrivateKey.from_private_bytes(live.read_regular(credential, 32))
        result = handle(Path('/var/lib/hb-g4'), live.read_regular('/opt/hb-g4/genesis.json',8192),
                        key, policy, request)
        print(live.canonical(result).decode())
    except Exception as error:
        print(live.canonical(dict(refused=type(error).__name__)).decode())
        return 1


if __name__ == '__main__':
    sys.exit(main())
