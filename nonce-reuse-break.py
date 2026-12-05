#!/usr/bin/env python3
"""Attack chain 2: ECDSA nonce reuse -> private key recovery.
Self-built target only. Two signatures sharing k: k=(z1-z2)/(s1-s2) mod n, d=(s1*k-z1)/r.
This is the PS3 / 2013-Android / blockchain.info R-reuse class of failure.
Replay: python3 nonce-reuse-break.py  (deterministic, offline, seconds)"""
import hashlib
P=2**256-2**32-977
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
def inv(a): return pow(a,N-2,N) if a%N else None
def add(P1,P2):
    if P1 is None: return P2
    if P2 is None: return P1
    if P1[0]==P2[0] and (P1[1]+P2[1])%P==0: return None
    if P1[0]==P2[0] and P1[1]==P2[1]: lam=3*P1[0]*P1[0]%P*inv(2*P1[1]%P)%P
    else: lam=(P2[1]-P1[1])%P*inv((P2[0]-P1[0])%P)%P
    x=(lam*lam-P1[0]-P2[0])%P
    return (x,(lam*(P1[0]-x)-P1[1])%P)
def mul(k,Pt):
    R=None
    while k:
        if k&1: R=add(R,Pt)
        Pt=add(Pt,Pt); k>>=1
    return R
# ---- self-built target: fixed d, fixed (bad) nonce k reused for two messages ----
d = int.from_bytes(hashlib.sha256(b'self-built-target-key-not-real-funds').digest(),'big') % N
k = int.from_bytes(hashlib.sha256(b'rng-broke-here-same-k-twice').digest(),'big') % N
msg1, msg2 = b'tx1: pay 0.1 BTC to vendor', b'tx2: pay 0.2 BTC to payroll'
def sign(z, k):
    R = mul(k, (Gx,Gy)); r = R[0] % N
    s = inv(k) * (z + r*d) % N
    return r, s
def hash_int(m): return int.from_bytes(hashlib.sha256(m).digest(),'big') % N
z1, z2 = hash_int(msg1), hash_int(msg2)
r, s1 = sign(z1, k)
_,  s2 = sign(z2, k)   # same k -> same r
pub = mul(d, (Gx,Gy))
# ---- attack: recover d from (r, s1, s2, z1, z2) ----
k_rec = (z1 - z2) * inv((s1 - s2) % N) % N
d_rec = (s1 * k_rec - z1) * inv(r) % N
print('recovered == target key:', d_rec == d)
print('recovered pubkey matches:', mul(d_rec,(Gx,Gy)) == pub)
print('verify sig1 with recovered key signs correctly:', sign(z1,k_rec)[0]==r and (inv(k_rec)*(z1+r*d_rec))%N==s1)
# ---- the math layer, for contrast: breaking an honest key by Pollard rho = 2^128 ----
print('honest-key ECDLP cost: ~2^128 group ops (not attempted, impossible)')
