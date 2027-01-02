"""Public proof of possession only. No vote, key loading, service change or admission."""
import hashlib
import http.client
import json
import os
import secrets
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

G4 = {'genesis_id': 'd92f2415c63da988bd8f721e82b9b82c98bdcbcfdaeb6aa4c2090f22408262e7', 'network_id': 'e7e05608618c0825af3ab3f92b329d6fce0c083d2c39825025467439f36ff12e', 'chain_id': 'd1049514bcecb0119633e72034aa5757607ca1879faaef82a2568acf767b9e44', 'canonical_genesis': '88015820e7e05608618c0825af3ab3f92b329d6fce0c083d2c39825025467439f36ff12e5820d1049514bcecb0119633e72034aa5757607ca1879faaef82a2568acf767b9e4401015820490f30e6d74e35c5e15c8a0b3b6fa3786f9d420b1a3710d1f33228009bc0471284010203181e84014a43472d5745534f2d7631190400191000'}
PEERS = {
    '153': ('e1f93d4f0642c2b4cac0f901e6c94d821849ec4a4e16923c49cc8cf647a4b257',
            'bc1c4305fa871fbfd448320e259eeb8d63cca0e6d1fbc825544c7f2f13166ec1'),
    '154': ('464df10f06ecf66665cc243584837b9788243cc93bf2b61faf1f7b676cf8e1ac',
            '492f096781c2cc880c67d87ac0b139b5c6db3671fdd31bbd7204751ec9b4bc2f'),
    '155': ('bc96b62d8cb1448e053a44a2bdf5d99a8b776e8a6ebe70a2cbb40bfdb551c273',
            '2e3600e612eeaa37c6f9d98cc45f0770b745558681bf8e933daa11b28eec8f9b'),
    '157': ('ae434ca6d25281f36519364cedce0817fe5882936f4570f831880e708137bfa2',
            '16269604e9f2f95907450279fa0409960bd985f83d18a38f0cf25299f499906e'),
}
DOMAIN = b'HB-TEP-TESTNET-CHALLENGE-v1\x00'


def request(path, data=None):
    conn = http.client.HTTPConnection('127.0.0.1', 47840, timeout=5)
    try:
        conn.request('GET' if data is None else 'POST', path,
                     None if data is None else json.dumps(data).encode(),
                     {'Content-Type': 'application/json'})
        response = conn.getresponse()
        raw = response.read(8193)
        if response.status != 200 or len(raw) > 8192:
            raise ValueError('local response')
        return json.loads(raw)
    finally:
        conn.close()


def contact(node, context, query=request):
    vid, public = PEERS[node]
    genesis = query('/genesis')
    if (genesis.get('bound') is not True or genesis.get('node_id') != vid or
            any(genesis.get(k) != v for k, v in G4.items())):
        raise ValueError('G4 binding')
    nonce = secrets.token_bytes(32)
    challenge = hashlib.sha256(b'HB-G4-CONTACT-v1\0' + bytes.fromhex(G4['genesis_id']) +
                               context.encode('ascii') + nonce).digest()
    start = time.monotonic()
    answer = query('/challenge', {'challenge': challenge.hex()})
    if (time.monotonic()-start > 10 or answer.get('node_id') != vid or
            answer.get('public_key') != public or answer.get('challenge') != challenge.hex()):
        raise ValueError('invalid signer response')
    signature = bytes.fromhex(answer['signature'])
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        signature, DOMAIN + bytes.fromhex(vid) + challenge)
    return dict(node=node, validator=vid, genesis=G4['genesis_id'], context=context,
                nonce=nonce.hex(), signature=signature.hex(), challenge=challenge.hex(),
                scope='G4_KEY_CONTACT_ONLY', production_vote=False)


def test():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from cryptography.exceptions import InvalidSignature
    from unittest.mock import patch
    node = '153'
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    vid = '01'*32
    def reply(path, data=None):
        if path == '/genesis':
            return dict(G4, bound=True, node_id=vid)
        if path != '/challenge':
            raise RuntimeError('unexpected path')
        sig = key.sign(DOMAIN + bytes.fromhex(vid + data['challenge']))
        return dict(data, node_id=vid, public_key=pub, signature=sig.hex())
    with patch.dict(PEERS, {node:(vid, pub)}):
        a = contact(node, 'test', reply)
        for field, value in [('signature', '00'*64), ('challenge', a['challenge']),
                             ('public_key', '00'*32), ('node_id', '11'*32), ('bound', False)]:
            def bad(path, data=None):
                out = reply(path, data)
                if field in out:
                    out[field] = value
                return out
            try:
                contact(node, 'test', bad)
            except (InvalidSignature, ValueError):
                continue
            raise RuntimeError('invalid proof accepted')
    print('Synthetic contact and rejection tests passed')


if __name__ == '__main__':
    if sys.argv[1:] == ['test']:
        test()
    else:
        context = '/'.join(os.environ[x] for x in ('GITHUB_SHA','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT'))
        try:
            proof = contact(sys.argv[1], context)
        except Exception as error:
            print('G4_CONTACT=UNVERIFIED', type(error).__name__)
            raise SystemExit(1)
        print('G4_CONTACT=VERIFIED', json.dumps(proof, sort_keys=True))
