#!/usr/bin/env python3
# Reference keygen / solution for CrackMe #6 (auto-generated).
# Recovers the unique secret via CRT over the three residue constraints.
P=[4194301,4194287,4194277]
R=[1336812,1711223,566819]  # x % P[i] == R[i]
POPCOUNT=41
def crt(rs,ms):
    from functools import reduce
    Mp=reduce(lambda a,b:a*b,ms); x=0
    for r,m in zip(rs,ms):
        Mi=Mp//m; x+=r*Mi*pow(Mi,-1,m)
    return x%Mp
if __name__=='__main__':
    S=crt(R,P)
    assert bin(S).count('1')==POPCOUNT, 'popcount check failed'
    print('%016x'%S)
