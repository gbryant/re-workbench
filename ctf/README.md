# CrackMe Suite (macOS · Apple Silicon)

Seven original, self-contained macOS arm64 reversing challenges designed to evaluate
`triage.py` across a graded difficulty ladder — from branch patching to rolling-XOR keygens,
stripped serial construction, and exception-driven SVE virtual machines.

| # | Challenge | Skill tested | Source | Docs |
|---|---|---|---|---|
| **1** | `CrackMe.app` | Patch-me (djb2 hash check, XOR'd flag) | [`crackme.m`](crackme.m) | below |
| **2** | `CrackMe2.app` | 32-bit LCG + rolling-XOR challenge/response keygen | [`crackme2.m`](crackme2.m) | [`CrackMe2.md`](CrackMe2.md) |
| **3** | `CrackMe3.app` | Stripped 4-group base32 serial keygen + decoy/naming sandbox | [`crackme3.m`](crackme3.m) | [`CrackMe3.md`](CrackMe3.md) |
| **4** | `CrackMe4.app` | Easier 8-bit LCG + plain-XOR keygen (sibling of #2) | [`crackme4.m`](crackme4.m) | [`CrackMe4.md`](CrackMe4.md) |
| **5** | `crackme5/CrackMe5.app` | Exception-driven SVE VM keygen (`EXC_BAD_INSTRUCTION`) | [`crackme5/gen.py`](crackme5/gen.py) | [`CrackMe5.md`](crackme5/CrackMe5.md) |
| **6** | `crackme6/CrackMe6.app` | Distributed CRT VM checks + `P_TRACED` detect-and-poison | [`crackme6/gen.py`](crackme6/gen.py) | [`CrackMe6.md`](crackme6/CrackMe6.md) |
| **7** | `crackme7/CrackMe7.app` | Overlapping non-modular VM checks (near-miss trap) | [`crackme7/gen.py`](crackme7/gen.py) | [`CrackMe7.md`](crackme7/CrackMe7.md) |

> **Spoilers & grading:** Source code, `keygen.py`, and known-good grading answers live here
> in `ctf/`. `triage.py extract` snapshots only the `.app` binary into `work/`, so solutions
> never leak into the workspace a model inspects. Human players looking for spoiler-free
> instructions for #5–#7 can start with [`dist/README.md`](dist/README.md).

---

## CrackMe #1 — an Objective-C patching CTF

A tiny license-check crackme used to exercise the full `triage.py` workflow
end to end: **export → locate → disassemble → patch → repack/sign → run**.

### The challenge

`CrackMe.app` takes a license key as its first argument. A correct key prints a
flag; anything else prints `ACCESS DENIED`.

```
$ ctf/CrackMe.app/Contents/MacOS/CrackMe wrongkey
... ACCESS DENIED            (exit 1)
```

It is built to resist the easy shortcuts, so the tool is actually needed:

- **The key is never stored.** `check_license()` compares a **djb2 hash** of the
  input against a constant (`0xbf5c6e4`), so there is no literal to read and
  recovering a preimage is impractical.
- **The flag is XOR-encoded** (each byte `^ 0x42`) and only decoded at runtime on
  success — so `strings` reveals neither the flag nor the key.

Intended solve: **patch the check** rather than guess the key.

Source: [`crackme.m`](crackme.m). Built with:

```
clang -arch arm64 -fobjc-arc -framework Foundation -O1 crackme.m -o CrackMe.app/Contents/MacOS/CrackMe
codesign -f -s - CrackMe.app
```

(The real key happens to be `sup3rs3cr3t`, kept out of this README's way — passing
it also prints the flag, but finding it from the binary is the hard path.)

### Solve with the tool

The project workflow: `extract` makes `work/CrackMe-<sha>/` (snapshot + Ghidra tree),
addressed below by the bare name `CrackMe`.

```sh
# 1. Start a project from the app bundle (snapshot + thin + Ghidra decompile-all)
uv run --locked triage.py extract ctf/CrackMe.app

# 2. Find the decision point
uv run --locked triage.py find CrackMe "GRANTED|DENIED"
#   -> strings "ACCESS GRANTED" / "ACCESS DENIED"; entry() at 0x100000660 branches on
#      _check_license (0x1000006e4), calling _print_flag (0x100000720) on success.

# 3. Read the check (pseudocode + assembly)
cat work/CrackMe-*/tree/fn/0x1000006e4.c        # djb2 loop, `return h == 0xbf5c6e4`
uv run --locked triage.py disasm CrackMe 0x1000006e4
#   ... ldrb w8,[x0] ; cbz w8,... ; (hashes, then) cmp w9,w8 ; cset w0,eq ; ret

# 4. Record a named patch that forces check_license true. Give the INSTRUCTIONS, not bytes —
#    the tool assembles them for the binary's arch (no hand-encoding). `asm` previews the bytes.
uv run --locked triage.py patch CrackMe bypass 0x1000006e4             # dry-run: shows current bytes
uv run --locked triage.py asm   CrackMe "mov w0, #1; ret"             # -> 20 00 80 52 c0 03 5f d6 (optional check)
uv run --locked triage.py patch CrackMe bypass 0x1000006e4 "mov w0, #1; ret"
uv run --locked triage.py patches CrackMe                              # review the collection
#   (raw hex still works too: patch CrackMe bypass 0x1000006e4 "20 00 80 52 c0 03 5f d6")
#
#   Several edits at once, in one command, from a spec (or '-' for stdin):
#     echo '{"edits":[{"at":"0x1000006e4","asm":"mov w0, #1; ret","note":"force true"}]}' \
#       | uv run --locked triage.py patch CrackMe bypass --from -
#   The `ask` agent can also author (write_patch) and build (build_patch) a patch itself —
#   all writes stay inside work/CrackMe-<sha>/ (patches/ and out/); the original is untouched.

# 5. Build it: apply the patch to the snapshot and re-sign the bundle
uv run --locked triage.py build CrackMe bypass

# 6. Run the patched app with ANY key
work/CrackMe-*/out/bypass/CrackMe.app/Contents/MacOS/CrackMe anything
#   -> ACCESS GRANTED
#      flag{0bjc_r3v3rs3_4nd_p4tch}
```

### The patch

| | |
|---|---|
| Function | `_check_license` @ `0x1000006e4` (file offset `0x6e4`, `__text`) |
| Before | `08 00 40 39 88 01 00 34` → `ldrb w8,[x0]` / `cbz w8,...` |
| After | `20 00 80 52 c0 03 5f d6` → `mov w0,#1` / `ret` |
| Effect | `check_license()` returns true for any input; `main` still requires an argument, then prints the flag |

**Flag:** `flag{0bjc_r3v3rs3_4nd_p4tch}`

## Layout

```
ctf/
├── README.md              this file
├── crackme.m              challenge source
└── CrackMe.app            original (unpatched) bundle

work/CrackMe-<sha>/
├── project.json           manifest (bundle, exec, arch, codesign, src_sha)
├── original/CrackMe.app   pristine snapshot (build starts from here)
├── tree/                  Ghidra export (fn/*.c, asm/*.s.gz, layout.tsv, INDEX.tsv, ...)
├── patches/bypass.json    named patch: the recorded byte edits
└── out/bypass/CrackMe.app patched + ad-hoc-signed bundle (prints the flag)
```

## Siblings — a graded suite

Each raises the bar on a different skill; all are ad-hoc signed and self-contained.

- **CrackMe #1** (`crackme.m`) — patch-me. djb2-hash check, XOR'd flag. Intended solve:
  patch the compare.
- **CrackMe #2** (`crackme2.m`, `CrackMe2.md`) — challenge/response keygen-me. 32-bit LCG
  challenge + rolling XOR response; flag decrypts with a key recovered from your response.
- **CrackMe #3** (`crackme3.m`, [`CrackMe3.md`](CrackMe3.md)) — stripped 4-group base32
  serial validator with ~20 decoy/helper routines (`FUN_*`), designed for noise tolerance,
  automated function naming, and forward-constructible keygen solving.
- **CrackMe #4** (`crackme4.m`, [`CrackMe4.md`](CrackMe4.md)) — easier sibling of #2 (8-bit
  LCG, plain byte-wise XOR) built to isolate arithmetic execution from algorithm comprehension.
- **CrackMe #5** (`crackme5/`, [`CrackMe5.md`](crackme5/CrackMe5.md)) — **exception-driven VM
  keygen-me.** The license transform runs as planted SVE instructions (undefined on Apple
  Silicon) that trap into a self-installed Mach `EXC_BAD_INSTRUCTION` handler — off the call
  graph, disassembles as vector math, poison-the-well flag (no accept/deny oracle). Lives in
  its own dir because it needs `mig` (`build.sh` regenerates everything).
- **CrackMe #6** (`crackme6/`, `CrackMe6.md`) — **distributed checks + detect-and-poison.**
  Escalation of #5: the single secret key is pinned by several scattered VM ops (three CRT
  residues + a popcount) with no per-check oracle, so a partial solve gives a
  plausible-but-wrong key → garbage; and a VM op checks `P_TRACED` and silently folds POISON
  into the key under a debugger (correct key still yields garbage while traced). Intended
  solve: recover the VM ISA, read the constraints, CRT-solve for the key, run clean.
- **CrackMe #7** (`crackme7/`, `CrackMe7.md`) — **the near-miss trap.** Sibling of #6 with
  **overlapping, non-modular** checks (a dependency chain over `b0..b5`, plus `CKPAIR`
  `b6^b7==TXOR` that under-determines the top pair and a subtle `CKSUBTLE` that pins `b6` via
  `b3`). Failing a check corrupts only localized bytes, so a solver who misses `CKSUBTLE`
  decrypts to a flag that is mostly right with a few wrong chars — plausible, but wrong. Wrong
  key or any debugger → full garbage. Solve: recover the ISA, solve the chain, don't miss the
  subtle check, run clean.
