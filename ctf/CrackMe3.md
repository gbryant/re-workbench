# CrackMe #3 — stripped serial validator (noise + function-naming sandbox)

CrackMe #3 is built **stripped**: no internal symbol names survive, so the ~20 helper
routines all show up as anonymous `FUN_<addr>` in the disassembler. Only a few of them
actually gate the check; the rest are plausible, nameable helpers (hashing, CRC, Galois
multiply, hex formatting, a version tag). Two things to exercise here:

1. **Noise tolerance** — can a local model find the needle (the gate and its three group
   relations) in a pile of lookalike functions?
2. **Function naming** — an exploration: point the model at a single anonymous function and
   have it infer the purpose and propose a name. The ground-truth map below is the grader.

This is intentionally a sandbox to explore the naming workflow before we formalize a design.

## The challenge

```
$ CrackMe3.app/Contents/MacOS/CrackMe3 MB77O-7Y5RW-AZKWU-S5GZD
... ACCESS GRANTED
flag{str1pp3d_symb0ls_ar3_n0is3}
```

The serial is **four base32 groups** (`A-Z2-7`), five chars each: `AAAAA-BBBBB-CCCCC-DDDDD`
(dashes and case are optional — input is normalized). Each group decodes to a 25-bit value.
The key is **constructible**: group A is free; the other three are determined.

```
B = mix25(A)                       # diffusion: xor rotl, add const, xor rotr
C = fold25( fnv1a(bytes3(A) ++ bytes3(B)) )
D = (A + rotl25(B,5) + rotr25(C,9) + 0x0ACE01) & 0x1FFFFFF
```

Reverse those three relations and you have a keygen that answers any A. (`mix25` and the
rotates are 25-bit; constants are in the binary.) The flag is XOR-encoded and gated on a
successful validate — #3 is about noise/naming, so unlike #2 it does **not** derive the flag
from the key: patching the gate, or XOR'ing `enc` with the visible key, both work too. The
intended, gradeable skill is understanding the functions.

Source: [`crackme3.m`](crackme3.m). Built, then stripped, then signed:

```
clang -arch arm64 -fobjc-arc -framework Foundation -O1 crackme3.m -o CrackMe3.app/Contents/MacOS/CrackMe3
strip -x CrackMe3.app/Contents/MacOS/CrackMe3 && strip CrackMe3.app/Contents/MacOS/CrackMe3
codesign -f -s - CrackMe3.app
```

## Solve / explore with the tool

```sh
uv run --locked triage.py extract ctf/CrackMe3.app

# The gate is reachable from entry(): the function whose return decides GRANTED/DENIED.
cat work/CrackMe3-*/tree/fn/0x100000660.c      # entry/main -> calls banner, validate, reveal_flag

# Noise triage: ask the model to find the decision point and ignore the decorative helpers.
uv run --locked triage.py ask CrackMe3 "entry() calls three functions. Which one is the license check,
  and which are noise? Then explain the three relations the check enforces." --models lms:<model-key>

# Naming exploration: hand it ONE anonymous function and ask for a name + purpose.
uv run --locked triage.py ask CrackMe3 "What does FUN_100000c5c do? Propose a concise function name." --models lms:<model-key>
```

## Ground truth (grading — kept in `ctf/` only)

`extract` snapshots just the binary into `work/`, so this map never lands in the project the
model analyzes. Addresses are from this build (`CrackMe3-30560ad7`); they are stable unless
you rebuild.

| addr | real name | purpose | role |
|---|---|---|---|
| `0x100000660` | `main` (`entry`) | orchestrator: banner → validate → flag | — |
| `0x1000007ac` | **`validate`** | length 20, base32, decode 4 groups, 3 relations | **THE GATE** |
| `0x100000ae0` | `norm` | uppercase + strip `-`/space; returns length | gate |
| `0x100000b54` | `is_b32` | char in base32 alphabet? | gate |
| `0x100000c5c` | `b32val` | base32 char → 0..31 (0xFF if invalid) | gate |
| `0x100000b70` | `grp_decode` | 5 base32 chars → 25-bit value | gate |
| `0x100000c80` | `calc_b` (`mix25` inlined) | B = diffusion mix of A | gate |
| `0x100000bbc` | `calc_c` | C = fold25(fnv1a(bytes3 A ‖ B)) | gate |
| `0x100000c04` | `calc_d` | D = checksum(A,B,C) | gate |
| `0x100000cc4` | `rotl25` | rotate-left within 25 bits | gate (used by calc_b/d) |
| `0x100000ce0` | `rotr25` | rotate-right within 25 bits | gate (used by calc_b/d) |
| `0x100000cfc` | `bytes3` | 25-bit value → 3 LE bytes | gate (used by calc_c) |
| `0x100000d14` | `fold25` | fold 32-bit hash → 25 bits | gate (used by calc_c) |
| `0x10000098c` | `fnv1a` | FNV-1a 32-bit hash | gate + banner |
| `0x1000008a8` | `reveal_flag` | XOR-decode `enc` with `kflag`, puts | flag |
| `0x100000700` | `banner` | prints version/hash/decoration line | **noise** |
| `0x100000910` | `build_ver` | builds `v1.0+<tag>` | noise |
| `0x100000a0c` | `grp_encode` | 25-bit value → 5 base32 chars | noise (used by build_ver) |
| `0x100000a3c` | `crc16` | GF-mixed rolling checksum | noise |
| `0x100000a9c` | `gf_mul` | GF(2⁸) multiply, poly 0x1b | noise |
| `0x100000958` | `to_hex` | integer → hex string | noise |
| `0x1000009bc` | `str_rev` | reverse a C string in place | noise |

**Known-good key:** `MB77O-7Y5RW-AZKWU-S5GZD` (A = `0x0C0FFEE`). Other valid keys exist for
any A — e.g. A=`0x1234567` → `SGRLH-AVCEH-QVX6U-FHKNX`. **Flag:** `flag{str1pp3d_symb0ls_ar3_n0is3}`.
`kflag = 9E 4D 1C 7B A6 30 D2 5F`.
