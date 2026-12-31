#!/usr/bin/env python3
# Reference keygen / solution for CrackMe #5 (auto-generated).
# Usage: keygen.py <nonce>  -> prints the 16-hex code valid for that nonce.
import sys
MASK=(1<<64)-1
K64=0x9e3779b97f4a7c15; K64_2=0xc2b2ae3d27d4eb4f; M=0xff51afd7ed558ccd; R=17
def rotl(x,n): return ((x<<n)|(x>>(64-n)))&MASK
def F(nonce):
    a=K64; a^=nonce&MASK; a=(a*M)&MASK; a^=a>>32; a=rotl(a,R); a^=K64_2; return a
if __name__=='__main__':
    n=int(sys.argv[1],0); print('%016x'%F(n))
