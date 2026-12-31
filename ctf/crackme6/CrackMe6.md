# CrackMe #6 — distributed checks + detect-and-poison

The escalation of [#5](../crackme5/CrackMe5.md). Same exception-driven VM (planted SVE
instructions that trap into a self-installed Mach `EXC_BAD_INSTRUCTION` handler), now with
two commercial-grade twists:

- **Distributed constant checks.** The one secret key is not tested in one place. Several
  scattered VM ops each check a different *property* of it and fold a "poison term" (zero
  iff that property holds) into the accumulator, which is then diffused by a multiply.
  There is no per-check boolean, so you can't patch one check, and a **partial** solve
  (satisfying some properties but not all) yields a plausible-but-wrong key → garbage, with
  no hint which property you missed.
- **Detect-and-poison anti-debug.** A VM op checks `P_TRACED` and, if a debugger is
  attached, folds `POISON` into the accumulator. It never branches or complains — under a
  debugger the flag silently degrades to garbage **even with the correct key**.

```
CrackMe6 <key:16hex>
```

A correct key, run **without a debugger**, prints the flag. A wrong key — or *any* run
under a debugger — prints garbage. There is no accept/deny branch: `candK = VM(key)` and
`flag = enc ^ candK`.

```
$ CrackMe6.app/Contents/MacOS/CrackMe6 c0ffee1337beef55
flag{d1str1but3d_ch3cks_p01s0n3d_w3ll}
$ lldb -b -o 'run c0ffee1337beef55' CrackMe6.app/Contents/MacOS/CrackMe6
... <garbage>                 # correct key, but traced -> poisoned
```

## The constraint system

The VM computes, over the embedded constants `PMOD[3]`, `RTGT[3]`, `POPTGT`, `POISON`, `MULK`:

```
acc = key
acc ^= (key % PMOD[0]) ^ RTGT[0];  acc *= MULK      # CRT residue 0
acc ^= (key % PMOD[1]) ^ RTGT[1];  acc *= MULK      # CRT residue 1
acc ^= (key % PMOD[2]) ^ RTGT[2];  acc *= MULK      # CRT residue 2
acc ^= popcount(key)   ^ POPTGT;   acc *= MULK      # validating constraint
acc ^= (traced ? POISON : 0);      acc *= MULK      # detect-and-poison
candK = acc
```

Each `PMOD[i]` is a ~22-bit prime; their product exceeds 2⁶⁴, so the three residues
`key ≡ RTGT[i] (mod PMOD[i])` pin a **unique** 64-bit key by the Chinese Remainder
Theorem. For that key (untraced) every poison term is zero, so `candK = key · MULK⁵`,
which is exactly what `enc` was baked against — the flag appears.

## Intended solve

1. Recognize the SVE run in `run_vm` and the handler's `switch(op)`; recover the VM ISA.
2. Read the embedded `PMOD[]`/`RTGT[]`/`POPTGT` and reconstruct the four property checks.
   Note the `sysctl(... KERN_PROC ...) & P_TRACED` inside the handler — that's the
   detect-and-poison; it's why dynamic analysis gives garbage.
3. Solve the constraint system: **CRT** over the three residues gives the unique key;
   the popcount check validates it. See [`keygen.py`](keygen.py) (`keygen.py` → the key).
4. Run the program with that key **without a debugger** → flag. (Attach a debugger and even
   the right key is poisoned, so you must solve it statically.)

The teaching points: the key is specified by a *system* of distributed constraints (miss
one → wrong key, no oracle), and the anti-debug is a silent *poison*, not a visible check —
you defeat it by understanding it statically and running clean, or by neutralizing the
`P_TRACED` fold.

## Build

```
./build.sh          # copies the SDK mach_exc.defs, runs mig, gen.py, compiles, bundles, signs
```

`gen.py` emits the binary, `keygen.py`, and `CrackMe6.truth.json` from one source of truth,
so they cannot drift. Source: [`crackme6.c`](crackme6.c) (generated), [`gen.py`](gen.py).
