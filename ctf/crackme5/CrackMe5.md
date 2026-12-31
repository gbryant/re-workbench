# CrackMe #5 — the exception-driven VM keygen-me

A keygen-me whose license transform is **not in the code**. It runs as a tiny
virtual machine whose "bytecode" is a run of **planted SVE instructions** that are
undefined on Apple Silicon, so each one traps into a **self-installed Mach
`EXC_BAD_INSTRUCTION` handler**. A disassembler shows SVE vector math; the real
semantics live only in the handler. Designed to exercise exception-driven
control flow and off-graph VM analysis.

```
CrackMe5 <nonce> <code>
  nonce : 32-bit challenge (decimal or 0x-hex)   e.g. 0x1337
  code  : 16 hex chars (a 64-bit value)
```

A correct `code` for the given `nonce` prints the flag. Anything else prints
**garbage** — there is no "ACCESS DENIED" to find and no accept/deny branch to patch.

```
$ CrackMe5.app/Contents/MacOS/CrackMe5 0x1337 942d563f5d3f141a
flag{3xcept10n_vm_h0tp_k3yg3n}
$ CrackMe5.app/Contents/MacOS/CrackMe5 0x1337 0000000000000000
;<garbage>
```

## Why the easy shortcuts fail

- **The transform is off the call graph.** `run_vm()` sets up the inputs, then
  executes a straight run of SVE words (`sub z0.b,p0/m,…`, `.long 0x0402…`, …) and
  `ret`s. Nothing is `bl`'d; there is no `check_license` to find. Each SVE word is
  *undefined* on Apple Silicon (no SVE), so it raises `EXC_BAD_INSTRUCTION`.
- **The logic lives in the exception handler.** A Mach exception server installed at
  startup (`task_set_exception_ports(…, EXC_MASK_BAD_INSTRUCTION, …, EXCEPTION_STATE)`)
  decodes each trapped word as a VM opcode (`op = (insn>>16)&0xff`, `arg = insn&0xffff`),
  updates a handler-private accumulator, advances `PC+4`, and resumes the thread with
  rewritten state. The accumulator never lives in a CPU register between steps, so you
  cannot read the algorithm from the mainline disassembly.
- **Poison-the-well, no oracle.** The flag is baked as `flag ^ K64` and decrypted at
  runtime with `candK`, the value the VM computes from your `code`. Only the correct
  `code` makes `candK == K64`; a near-miss decrypts to plausible-looking garbage. There
  is no boolean to flip — patching your way to the `printf` just prints garbage.

## Intended solve

1. Notice `run_vm` is a block of SVE/`.long` words that never execute as vector math
   (Apple Silicon traps them). Find the `task_set_exception_ports` install and the
   `catch_mach_exception_raise_state` handler.
2. Recover the **VM ISA** from the handler's `switch (op)` and the referenced constants
   `KEYC[] = { K64_2, Minv }`, then read the inline **bytecode** (the opcode/arg packed
   into each trapped word) to reconstruct the program:

   ```
   candK = Inv(code, nonce):
     a  = code
     a ^= K64_2
     a  = rotr(a, 17)
     a ^= a >> 32
     a *= Minv            # Minv = modinv(M, 2^64)
     a ^= nonce
   accept iff candK == K64 ; flag = enc ^ candK
   ```
3. Invert it to get the **keygen** `code = F(K64, nonce)`:

   ```
   a  = K64
   a ^= nonce
   a *= M                 # M = Minv^-1 mod 2^64
   a ^= a >> 32
   a  = rotl(a, 17)
   a ^= K64_2
   code = a
   ```
   See [`keygen.py`](keygen.py): `keygen.py <nonce>` prints the valid code.

## Honest notes on anti-analysis strength

- **Static:** strong. The transform is only recoverable by reversing the handler's
  interpreter plus the inline opcodes; `strings`/decompiler shows SVE math and a
  `printf`, no key and no compare.
- **Dynamic:** *softer than it looks.* Because the program re-installs the task
  `EXC_BAD_INSTRUCTION` port in `main` (after a launcher's own install), it runs fine
  under a plain `lldb` **launch** — the flag prints. The debugger-contention that makes
  hardened binaries hostile to debugging comes from `EXC_BREAKPOINT`
  contention and anti-tamper, not from this handler by itself. A real
  **detect-and-poison** anti-debug (trace check that feeds the VM a wrong constant) is
  the planned CrackMe #6 escalation; this one keeps the mechanism clean for teaching.

## Build

```
./build.sh          # regenerates sources (gen.py + mig), compiles, bundles, signs
```

Everything downstream of `gen.py` is derived, so the binary and `keygen.py` cannot
drift apart. `CrackMe5.truth.json` records the constants, flag, and sample codes.

Source: [`crackme5.c`](crackme5.c) (generated), [`gen.py`](gen.py) (the generator).
