#!/usr/bin/env python3
# Reference keygen / solution for CrackMe #7 (auto-generated).
# Solves the overlapping chain + both top-pair checks for the UNIQUE key.
T=[0xd7,0x0a,0x77,0xa4,0x39,0xd6]
TXOR=0x55; TSUB=0xf6
def rol8(x,n): return ((x<<n)|(x>>(8-n)))&0xFF
def ror8(x,n): return ((x>>n)|(x<<(8-n)))&0xFF
b=[0]*8
b[0]=T[0]
b[1]=(T[1]+b[0])&0xFF
b[2]=T[2]^rol8(b[1],1)
b[3]=(T[3]-b[1])&0xFF
b[4]=T[4]^b[2]^b[0]
b[5]=(T[5]+b[3])&0xFF
# CKSUBTLE pins b6 (overlaps b3); CKPAIR then gives b7. Missing CKSUBTLE is the near-miss trap.
b[6]=ror8((TSUB-b[3])&0xFF,3)
b[7]=b[6]^TXOR
K=sum(b[i]<<(8*i) for i in range(8))
if __name__=='__main__': print('%016x'%K)
