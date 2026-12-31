# libc stubbing for the emulation harness — design spec

**Status:** PLANNED / deferred (2026-12-17). We decided to hold implementation until we
hit more libc blockers in real work, then build Phase 1. This doc is written to be
implementable cold.

**Owner surface:** `triage_emu.py` (the Unicorn harness) + a small `export_tree.py`
addition. No change to the ask agent or tools — stubbing is transparent to `emu.call`.

---

## 1. Why

The harness's premise is *oracle-free ground truth by executing the binary's real
functions* (see memory `emulation-diff-harness`). Today that only works for
**self-contained** functions — rainyday's decrypt/decompress/crc32, the CM2/CM4 keygen
leaves. The moment a function calls `strlen` / `sscanf` / `strcmp` / `memcpy` / `malloc`,
execution jumps into an unmapped import and faults (`UC_ERR_INSN_INVALID` /
unmapped-fetch).

Stubbing libc — intercepting external calls and emulating their effect in Python —
widens EMU-VERIFY to the large class of validation / parsing / transform / keygen code
that touches libc. It also extends `Emu.diff` coverage the same way.

**Concrete payoff already identified:** the IOLI `core_0x05` targets (x64 **and** arm)
are `sscanf`-bound, so their password check can't be emulated end-to-end today. They are
the natural **acceptance test**: "make `core_0x05` emulate to completion and match the
live binary."

## 2. What we already have (keeps the work small)

- **`tree/imports.tsv`** — `lib \t symbol \t caller_addrs(comma)` for every format,
  emitted by `export_tree.py` (~L255–458 via Ghidra `getExternalFunctions()` /
  `getExternalLocation()`; it already distinguishes thunks, see L326/L376). Gives us the
  symbol↔site mapping for free. Examples observed:
  - ELF x64: `__isoc99_sscanf  0x004010c0,0x004011d6,0x00401225` (first is the
    `.plt.sec` stub, rest are callers)
  - Mach-O: `/usr/lib/libSystem.B.dylib \t _sscanf \t 0x100000660` (**caller only** — the
    `__stubs` entry is *not* listed; see wrinkle in §4.1)
  - PE/WinCE: `COREDLL \t scanf \t 0x0001115c,...`
- **`Convention`** (`triage_emu.py:52`) already encodes arg registers, return register,
  SP/PC, and the LR-vs-pushed-return ABI per (arch, format). A handler reads args and
  returns a value through the *same* object `call()` uses — so handlers are arch-agnostic.
- **`alloc()` / scratch arena** (`triage_emu.py:164`, `SCRATCH_BASE`) — a ready-made
  `malloc` backing store.
- **Layout sections** (`layout.tsv`) — identify thunk/import regions per format:
  ELF `.plt`/`.plt.sec`/`.got.plt`, Mach-O `__stubs`/`__got`, PE `.idata`/IAT.

## 3. Architecture — three components

1. **Interception layer** (in `triage_emu.py`) — route every external call to a Python
   dispatcher.
2. **Handler library** — Python implementations of individual libc functions, operating
   on emulated memory via `read`/`write`/`alloc`.
3. **Format + variadic subset** — `sscanf`/`printf`/`sprintf` with a pragmatic specifier
   set and per-platform vararg rules. (Correctness-critical; its own phase.)

## 4. Phase 1 — interception + non-format handlers

High value, lower risk, de-risks the interception design. Target ~300 lines in
`triage_emu.py` + a small `export_tree.py` addition.

### 4.1 Import-slot resolution (the one format-specific wrinkle)

`imports.tsv` lists *call sites*, not the stub/pointer address we want to trap on. ELF is
easy (the stub sits in `.plt`/`.plt.sec`, derivable from layout), but **Mach-O and PE
need the import *pointer slot*** (`__got`/`la_symbol_ptr`, IAT) which Ghidra knows and we
don't emit yet.

**Add to `export_tree.py`:** emit `tree/import_slots.tsv` = `symbol \t slot_va \t
stub_va`, from Ghidra's external location / relocation / thunk data (the external-symbol
walk at L255–L376 already has the objects in hand). `slot_va` = the pointer the call
indirects through; `stub_va` = the trampoline, when present.

### 4.2 Trap-page dispatch (the Qiling-style trick)

At `map_image` time, after mapping the image:
1. Map a dedicated **trap page** (e.g. `TRAP_BASE = 0x5200_0000`, clear of the
   image/stack/scratch/RET_SENTINEL ranges — see the existing constants at
   `triage_emu.py:42–49`).
2. For each import, assign a unique trap address `TRAP_BASE + i*4` and record
   `trap_addr → symbol`.
3. **Redirect the binary's own pointer** so a real `call`/`bl` lands on the trap:
   - ELF: overwrite the `.got.plt` entry for the symbol with `trap_addr`.
   - Mach-O: overwrite the `__got`/`la_symbol_ptr` slot with `trap_addr`.
   - PE: overwrite the IAT entry with `trap_addr`.
   (All three are `slot_va` from `import_slots.tsv`.)
4. Install **one** `UC_HOOK_CODE` (or block hook) that fires when `PC` is in the trap
   page: map `PC → symbol`, invoke the handler, set the return register, and **return to
   caller** — pop the return address (x86) or jump to `LR` (ARM) exactly as `call()` does
   via `Convention`. Unknown symbol → raise a clear `EmuError("no stub for <sym>")` so a
   missing stub is loud, never silent.

This keeps interception in one place and arch-agnostic; only slot-writing is
format-specific, and it's three one-liners keyed off `import_slots.tsv`.

### 4.3 Handler library (starter set, growable)

Each reads args via `self.conv.int_regs` / stack and returns via the return register.
Start with the ~15 that cover most targets:

- strings: `strlen`, `strcmp`, `strncmp`, `strcpy`, `strncpy`, `strchr`
- memory: `memcpy`, `memmove`, `memset`, `memcmp`
- heap: `malloc`, `calloc`, `realloc`, `free` (back onto `alloc()`/scratch; `free` is a
  no-op; optionally a bump-free list later)
- convert: `strtoul`, `strtol`, `atoi`
- output: `puts`, `putchar`, `fputs` (capture to an in-Emu buffer, expose as
  `e.stdout`), `fflush` (no-op)
- control: `exit`/`_exit`/`abort` → stop emulation with a recorded exit code;
  `__stack_chk_fail` → raise (stack canary tripped = a real finding)
- objc/runtime no-ops seen in Mach-O: `objc_autoreleasePoolPush/Pop`,
  `___stack_chk_guard` read → return a fixed canary

A registry `dict[str, callable]` plus a `@stub("name")` decorator keeps it extensible.
Normalize the Mach-O leading underscore (`_sscanf` ≡ `sscanf`) and the glibc
`__isoc99_` prefix when looking up handlers.

## 5. Phase 2 — format + variadic (`sscanf` / `printf` / `sprintf`)

The fiddly, correctness-critical part. Two hazards:

1. **Mini format parser.** Support a pragmatic subset: `%d %u %x %X %2x %s %c %% %ld
   %lu` (+ width/`*`-suppress as needed). Raise clearly on an unsupported specifier
   rather than guessing. `sscanf` reads from an in-Emu C string and *writes results back
   to pointer args*; `printf`/`sprintf` format into the capture buffer / a dest pointer.
2. **Variadic conventions differ by platform — get this wrong and EMU-VERIFY lies:**
   - SysV x64 (Linux/ELF): named+varargs in `rdi,rsi,rdx,rcx,r8,r9` then stack.
   - **Apple arm64 (macOS): *all* varargs go on the stack**, not `x1–x7` — distinct from
     AAPCS64's register varargs. This is the main trap for the Mach-O crackmes.
   - AAPCS32 (WinCE ARM): `r0–r3` then stack (with 8-byte alignment rules).
   Implement a `va_args(conv, fmt, first_vararg_index)` iterator that yields successive
   vararg pointers/values per the target's rule; branch on `conv.name`.

Validate by running `core_0x05` (x64 + arm) end-to-end and matching the **live binary's**
accept/reject + output byte-for-byte.

## 6. Risks & discipline

- **A wrong stub is worse than no stub** — it silently corrupts ground truth. Every
  handler must be validated against the real binary (run it natively, compare).
- Keep unknown symbols / specifiers **loud** (raise), never best-effort-guess.
- Stateful libc (FILE*, `errno`, locale, threads) — out of scope; capture stdout, fix
  `errno=0`, ignore the rest until a target needs it.
- Keep stubbing **opt-in or auto** but always reported: `call()` should log which stubs
  fired, so an EMU-VERIFY PASS is never silently resting on a stub.

## 7. Acceptance tests

- `core_0x05_x64` and `core_0x05_arm`: `emu.call(check, [ptr("88")])` runs to completion;
  result matches the live binary (ACCESS behavior + "Password OK!").
- Regression: rainyday PE gates, CM2/CM4 keygen leaves, and `tests/test_agent_parser.py`
  (27/27) unaffected — stubbing must not touch self-contained functions.
- Add a focused test that `emu.call` on a `strlen`/`strcmp`-based helper returns the libc
  result.

## 8. Touch points (files/functions)

- `export_tree.py` — add `import_slots.tsv` emission near the external-symbol walk
  (~L255–L376).
- `triage_emu.py`:
  - `map_image` (~L141) — map trap page, write trap addrs into import slots, install the
    dispatch hook.
  - new `Stubs` registry + handlers (new section).
  - `call()` (~L237) — surface fired-stub log; no ABI change (reuses `Convention`).
  - `Convention` (L52) / `_convention` (L66) — add `va_rule` field ("regs"/"stack") per
    (arch, format) for Phase 2.
- `can_emulate` / status (`triage_emu.py:318`) — report stub coverage.

## 9. Test fixtures already on hand (work/)

- `core_0x05-df55c897` (ELF x64) + `core_0x05.arm.exe-e8b9faa4` (PE/WinCE ARM) — the
  `sscanf`-bound acceptance targets.
- `CrackMe-d4109eb4`, `CrackMe2/3/4` (Mach-O arm64) — mixed libc use (`malloc`, `sprintf`,
  `strtoul`, `NSLog`).
- rainyday — the self-contained regression anchor.
