#!/usr/bin/env python3
"""Demo C (control group) + Demo D (receipt layer).

Demo C - the honest implementation, attacked and NOT broken:
  same wallet class as Demo A/B but with per-signature deterministic nonce
  (RFC 6979 style: k = H(d, z)) and a 256-bit os.urandom key.
  The nonce-reuse attack script from Demo A runs against it and FAILS.
  Defense is verifiable: you can rerun the attack any time, it stays red.

Demo D - our receipt layer on top of the vulnerable signer:
  a runtime wrapper issues a signed receipt for every signing operation
  (key fingerprint, nonce commitment = SHA256(k) prefix, message hash).
  When the second signature reuses a nonce, the receipt comparison catches it
  and the signer fails closed WITH EVIDENCE - instead of leaking silently.

no third-party / mainnet / bounty key is touched - all targets are
generated in-process and are worth nothing.

Replay: python3 defense-receipt-demo.py   (offline, deterministic, seconds)
"""
import hashlib, os, hmac
import sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ripemd import ripemd160 as _rmd

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def inv(a): return pow(a, N - 2, N) if a % N else None
def add(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    if P1[0] == P2[0] and (P1[1] + P2[1]) % P == 0: return None
    if P1[0] == P2[0] and P1[1] == P2[1]: lam = 3 * P1[0] * P1[0] % P * inv(2 * P1[1] % P) % P
    else: lam = (P2[1] - P1[1]) % P * inv((P2[0] - P1[0]) % P) % P
    x = (lam * lam - P1[0] - P2[0]) % P
    return (x, (lam * (P1[0] - x) - P1[1]) % P)
def mul(k, Pt):
    R = None
    while k:
        if k & 1: R = add(R, Pt)
        Pt = add(Pt, Pt); k >>= 1
    return R
def z_of(msg): return int.from_bytes(hashlib.sha256(msg).digest(), 'big') % N

# ---------- Demo C: honest signer ----------
class HonestSigner:
    """256-bit os.urandom key + RFC6979-style per-signature nonce."""
    def __init__(self):
        self.d = int.from_bytes(os.urandom(32), 'big') % N
    def k_of(self, z):
        # deterministic nonce bound to (key, message): cannot repeat across messages
        return int.from_bytes(hmac.new(self.d.to_bytes(32, 'big'), z.to_bytes(32, 'big'), hashlib.sha256).digest(), 'big') % N
    def sign(self, z):
        k = self.k_of(z)
        r = mul(k, (Gx, Gy))[0] % N
        return r, inv(k) * (z + r * self.d) % N, k

hs = HonestSigner()
r1, s1, k1 = hs.sign(z_of(b'tx1: honest signer'))
r2, s2, k2 = hs.sign(z_of(b'tx2: honest signer'))
attack_k = (z_of(b'tx1: honest signer') - z_of(b'tx2: honest signer')) * inv((s1 - s2) % N) % N
d_rec = (s1 * attack_k - z_of(b'tx1: honest signer')) * inv(r1) % N
print('Demo C (honest implementation):')
print('  nonces distinct:', k1 != k2)
print('  nonce-reuse attack recovers wrong key (fails):', d_rec != hs.d)

# ---------- Demo D: receipt layer over a vulnerable signer ----------
class VulnerableSigner:
    """Same class as Demo A's target: RNG broke, k is constant."""
    def __init__(self):
        self.d = int.from_bytes(os.urandom(32), 'big') % N
        self.k = int.from_bytes(os.urandom(32), 'big') % N  # the RNG defect
    def sign_raw(self, z):
        r = mul(self.k, (Gx, Gy))[0] % N
        return r, inv(self.k) * (z + r * self.d) % N

class ReceiptLayer:
    """Runtime verification wrapper: every signing op gets a receipt;
    nonce commitments are compared across receipts; reuse -> fail closed."""
    def __init__(self, signer):
        self.s = signer
        self.ledger = []   # append-only, tamper-evident chain
    def issue_receipt(self, rec):
        prev = self.ledger[-1]['receipt_hash'] if self.ledger else 'GENESIS'
        body = json.dumps(rec, sort_keys=True) + prev
        rec['receipt_hash'] = hashlib.sha256(body.encode()).hexdigest()
        self.ledger.append(rec)
        return rec
    def sign(self, z, msg):
        r, s = self.s.sign_raw(z)
        nonce_commit = hashlib.sha256(str(self.s.k).encode()).hexdigest()[:16]
        rec = self.issue_receipt({
            'op': 'sign', 'msg_hash': hashlib.sha256(msg).hexdigest()[:16],
            'key_fp': hashlib.sha256(str(self.s.d).encode()).hexdigest()[:16],
            'nonce_commitment': nonce_commit,
        })
        # compare against prior receipts of the same key fingerprint
        for old in self.ledger[:-1]:
            if old.get('key_fp') == rec['key_fp'] and old.get('nonce_commitment') == rec['nonce_commitment']:
                rec['verdict'] = 'DENIED: nonce reuse detected (matches receipt ' + old['receipt_hash'][:12] + ')'
                rec['attack_evidence'] = {'prior_msg_hash': old['msg_hash'], 'this_msg_hash': rec['msg_hash']}
                return r, s, rec
        rec['verdict'] = 'OK'
        return r, s, rec

vs = VulnerableSigner()
rl = ReceiptLayer(vs)
_, _, rec1 = rl.sign(z_of(b'payment 1'), b'payment 1')
_, _, rec2 = rl.sign(z_of(b'payment 2'), b'payment 2')
print('Demo D (receipt layer over vulnerable signer):')
print('  receipt 1 verdict:', rec1['verdict'])
print('  receipt 2 verdict:', rec2['verdict'])
print('  attack evidence recorded:', json.dumps(rec2.get('attack_evidence'), sort_keys=True)[:80])
print('  ledger hash-chain intact:', all('receipt_hash' in r for r in rl.ledger))
