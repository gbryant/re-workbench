# CrackMe #7 — the near-miss trap (overlapping checks)

A nastier sibling of [#6](../crackme6/CrackMe6.md). Same exception-driven VM (planted SVE
instructions trapping into a self-installed Mach `EXC_BAD_INSTRUCTION` handler) and the same
detect-and-poison anti-debug, but the distributed checks are **overlapping and non-modular**
and arranged around a **"looks-right-but-isn't" trap**: a partial solve decrypts to a flag
that is *mostly correct with a few wrong characters*, so you think you're one byte away when
you've actually missed a check.

```
CrackMe7 <key:16hex>
```

```
$ CrackMe7.app/Contents/MacOS/CrackMe7 3366995ac3b4e1d7
flag{0v3rl4pp1ng_n34r_m1ss_tr4p_v7}
$ CrackMe7.app/Contents/MacOS/CrackMe7 693c995ac3b4e1d7     # missed one check
flag{0?irl4pp1?=_n34r_?kss_tr4??v7}                         # plausible, but WRONG
```

## The checks (overlapping, non-modular)

The 8 key bytes `b0..b7` are pinned by a **dependency chain** plus two checks on the top pair:

```
CK0 : b0                      == T0
CK1 : (b1 - b0)      & 0xff   == T1          # needs b0
CK2 : b2 ^ rol8(b1,1)         == T2          # needs b1
CK3 : (b3 + b1)      & 0xff   == T3          # needs b1
CK4 : b4 ^ b2 ^ b0            == T4          # needs b2,b0
CK5 : (b5 - b3)      & 0xff   == T5          # needs b3
CKPAIR   : b6 ^ b7            == TXOR        # 2 unknowns, 1 equation -> a FAMILY
CKSUBTLE : (rol8(b6,3)+b3) & 0xff == TSUB    # overlaps b3, PINS b6 -> uniqueness
```

Failing a check corrupts only **localized bytes** of the accumulator (not a global scramble),
so a near-miss key yields a near-miss flag. For the correct key every check passes and
`candK == key`, so `flag = enc ^ key`.

## The trap

`CKPAIR` is the obvious constraint on the top two bytes, but it only fixes `b6 ^ b7` — a
whole family of `(b6, b7)` satisfies it. The byte is actually pinned by `CKSUBTLE`, which is
easy to overlook: it reads `b6` *and* `b3`, so it doesn't look like it's "about" the top
bytes at all. A solver who finds the chain and `CKPAIR` but misses `CKSUBTLE` picks some
pair-consistent `(b6, b7)` and gets a key whose low six bytes are right. Because the
corruption is byte-local, the decrypted flag is correct everywhere except the positions
those two bytes touch — a handful of garbled characters in an otherwise perfect `flag{…}`.
No "ACCESS DENIED", no obvious garbage: it *looks* right.

Miss more than one check and more characters rot; a wrong key or **any run under a debugger**
(the `P_TRACED` check globally scrambles the accumulator) gives full garbage.

## Intended solve

1. Recover the VM ISA from the handler; read the targets `T[0..5]`, `TXOR`, `TSUB`.
2. Solve the chain for `b0..b5`, then realize `CKPAIR` under-determines the top pair and
   **you must also satisfy `CKSUBTLE`** (`b6 = ror8((TSUB - b3) & 0xff, 3)`, then
   `b7 = b6 ^ TXOR`). See [`keygen.py`](keygen.py).
3. Run the key **without a debugger**.

Teaching points: distributed, *overlapping* constraints resist solving a check in isolation;
an under-determining "obvious" check next to a subtle disambiguating one makes a partial
solve look successful; and a byte-local (non-avalanching) key schedule is what turns a
near-miss key into a near-miss flag instead of noise.

## Build

```
./build.sh          # SDK mach_exc.defs -> mig -> gen.py -> clang -> bundle -> ad-hoc sign
```

`gen.py` contains simulation asserts (correct → flag, near-miss → plausible, wrong/traced →
garbage) and emits the binary, `keygen.py`, and `CrackMe7.truth.json` (which records the
secret key and a concrete near-miss demo) from one source of truth.
