#!/usr/bin/env python3
"""BTC cold wallet pubkey->address verification (P2SH-P2WPKH nested SegWit).
Replayable: python3 verify-pubkey-to-address.py
Public key from public post @shentuqc 2026-12-05; address 34xp4v... is Binance's well-known cold wallet."""
import hashlib
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ripemd import ripemd160 as _rmd
PK = bytes.fromhex('02a720e54e39b28434a4c55462718b4584db973331a834141b8cad7e52c317f695')
TARGET = '34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo'
def b58check(b):
    alpha='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n=int.from_bytes(b,'big'); s=''
    while n: n,r=divmod(n,58); s=alpha[r]+s
    pad='1'*(len(b)-len(b.lstrip(b'\x00')) - 0) if b.startswith(b'\x00') else ''
    return '1'*0+s
def b58(b):
    alpha='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n=int.from_bytes(b,'big'); s=''
    while n: n,r=divmod(n,58); s=alpha[r]+s
    # leading zero bytes -> '1's
    lz=len(b)-len(b.lstrip(b'\x00'))
    return '1'*lz+s
h1 = _rmd(hashlib.sha256(PK).digest())
rs = b'\x00\x14' + h1
sh = _rmd(hashlib.sha256(rs).digest())
payload = b'\x05'+sh
addr = b58(payload+hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4])
print('pubkey -> hash160 -> P2SH-P2WPKH address:', addr)
print('target:', TARGET)
print('MATCH:', addr==TARGET)
