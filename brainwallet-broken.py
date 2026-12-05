#!/usr/bin/env python3
"""Brainwallet break demonstration (implementation-layer, NOT math-layer).
We derive private keys from weak passphrases and verify on-chain that real funds
passed through them and were swept. Replay: python3 brainwallet-broken.py
This proves: Bitcoin is breakable at the implementation layer (weak entropy).
It equally proves the math layer is NOT breakable: these breaks take seconds
because the keyspace was tiny (human passphrases), not because ECDLP fell."""
import hashlib, json, urllib.request
from ripemd import ripemd160 as _rmd
P=2**256-2**32-977
Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
def inv(a): return pow(a,P-2,P)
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
def b58(b):
    alpha='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n=int.from_bytes(b,'big'); s=''
    while n: n,r=divmod(n,58); s=alpha[r]+s
    lz=len(b)-len(b.lstrip(b'\x00'))
    return '1'*lz+s
def p2pkh(priv):
    pub=mul(priv%N,(Gx,Gy))
    pk=bytes([2+(pub[1]&1)])+pub[0].to_bytes(32,'big')
    h1=_rmd(hashlib.sha256(pk).digest())
    payload=b'\x00'+h1
    return b58(payload+hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4])
for pw in ['password','satoshi nakamoto']:
    priv=int.from_bytes(hashlib.sha256(pw.encode()).digest(),'big')
    a=p2pkh(priv)
    d=json.load(urllib.request.urlopen(urllib.request.Request(f'https://blockstream.info/api/address/{a}',headers={'User-Agent':'replay/1.0'}),timeout=30))['chain_stats']
    print(f'passphrase={pw!r}\n  privkey sha256={hashlib.sha256(pw.encode()).hexdigest()}\n  P2PKH={a}\n  chain: txs={d["tx_count"]} received={d["funded_txo_sum"]/1e8:.8f} BTC swept={d["spent_txo_sum"]/1e8:.8f} BTC')
