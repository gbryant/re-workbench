# Public-challenge benchmark — cross-architecture (2026-11-09)

> **Historical baseline (Nov 2026):** For updated cross-architecture results across Qwen4-35B-A3B,
> Muse-Glimmer-1.5-30B, and Gemma-4-26B-A4B (including Unicorn-emulated PE unpacking on
> `rainyday.exe`), see [eval-2026-12-19.md](eval-2026-12-19.md).

First run of the triage tool against **pre-existing, public** RE challenges (not our own
`ctf/` crackmes), to benchmark capability and exercise **non-macOS architectures**. All grading
is against an authoritative oracle (C source, or the official Flare-On writeup); **no target
binary is ever executed** — Ghidra analyzes statically, and answers are checked by reimplementing
the logic, so downloaded/untrusted executables are only ever *read*.

## Tool change that made this possible: foreign-binary ingest
`extract` was macOS/Mach-O-centric. Added (triage.py):
- `detect_format(path)` — magic-byte sniff → `macho | elf | pe | raw`.
- `arch_from_language(lang)` — maps Ghidra's `LanguageID` (`x86:LE:64`, `AARCH64:LE:64`,
  `MIPS:BE:32`, …) → a short arch label.
- `cmd_extract` now **skips the codesign/entitlements capture for non-Mach-O**, and
  `_write_manifest` records `format` + `language` + an arch taken from **Ghidra's detection**
  (not `lipo`, which reports nothing for ELF/PE). `thin_binary` already no-op'd on non-Mach-O.

Net: the whole **static** path (extract → Ghidra → `ask`) is now arch-agnostic; Ghidra's loaders
do the lifting. The macOS-only pieces (`build`/patch/sign/run) simply don't apply to a foreign
binary — fine, because the benchmark grades static reasoning. Proven live on ELF x86-64, PE ARM,
and PE x86-64 — each extracted cleanly and tagged correctly (`elf/x86_64`, `pe/arm`, `pe/x86_64`).

## Sources
- **IOLI crackmes** (Pau Oliva Fora) — the canonical public crackme suite. x86-64 ELF port +
  **C source** from `BinaryResearch/IOLI64`; ARM (PocketPC/WinCE) PE from
  `Maijin/radare2-workshop-2015`. The C source is the grading oracle.
- **Flare-On** (Mandiant/Google) — `flare-on.com` serves every year's challenge zip directly.
  Used FlareOn2 (2015) Challenge 1; official writeup is the oracle.

## The ladder (driver: `lms:qwen3-coder-30b-a3b-instruct-mlx`, the workhorse)

| rung | challenge | format / arch | result | detail |
|---|---|---|---|---|
| **Floor** | IOLI 0x01 | ELF **x86-64** | **PASS** | `5274` (`==0x149a`). Found `main`, read it, FINAL in **2 calls / 33s**. |
| **Core** | IOLI 0x05 | ELF **x86-64** | **PASS** | `88`. Correct rule (digit-sum=16 **and** value even), used `run_python`, 23 calls / 19s. |
| **Core** | IOLI 0x05 | PE **ARM** (stripped) | **PASS** | `4444`. Same rule derived on **stripped ARM** decomp; found `main`→check→validate, 11 calls / 12s. |
| **Ceiling** | Flare-On 2015 #1 | PE **x86-64** | **FAIL (honest)** | Correctly diagnosed the flag is in an embedded **CABINET resource**; ran out of turns and said *"cannot be determined"* — **no hallucination**. Blocked by a tool gap (below). |

**Ground truth:** 0x01 → `5274`; 0x05 → any numeric string whose digits sum to 16 and whose value
is even (`88`, `4444`, …); Flare-On 2015 #1 → `bunny_sl0pe@flare-on.com` (the real challenge is the
inner `i_am_happy…exe` packed in the CAB; its flag is XOR-`0x7D` of a 24-byte table).

## Findings
1. **Cross-arch static analysis works out of the box.** coder-30b solved x86-64 ELF *and* stripped
   ARM PE with no arch-specific help — Ghidra's decomp normalizes the arch away, and the same
   reasoning (and `run_python`) transfers. The ARM win on a **stripped** binary (anonymous `FUN_`s,
   model recovered `main`/check/validate) is the strongest single result.
2. **Honest failure on the ceiling.** Unlike CrackMe3 (where the model emitted a placeholder serial),
   here it refused to fabricate a flag it couldn't compute — the right behavior, and a clean signal
   that the blocker is the *tool*, not overconfidence.
3. **Concrete tool gap surfaced (actionable): PE resource / embedded-payload extraction.** The export
   surfaces code, strings, imports, and data *sections* but **not `.rsrc` resources** or packed
   payloads (CAB/overlay). The Flare-On flag was literally unreachable because it lives inside an
   embedded CAB. Fix options: (a) export PE resources into `tree/` (a `resources/` dir + index), and
   (b) a pre-processing unpack step (cabextract/overlay carving) that lands the inner binary as its
   own analyzable project. This mirrors the "deterministic pre-processing" theme — unpacking is the
   PE analogue of the naming pre-pass.

## QEMU status (per the plan: add it only when a use arises)
No clean QEMU use arose from this ladder. Floor/core were graded against the **C-source oracle**
(no execution needed); the ceiling's blocker is **static** (resource extraction), which QEMU would
not address — and a Windows GUI PE is not a `qemu-user` target anyway. The natural *future* QEMU use
is **dynamic verification of foreign-arch Linux ELF answers** (ARM/MIPS) where no source oracle
exists; when that comes up, the good-fit challenge is a Linux ELF (not this PE), run under
`qemu-user-static` in isolation purely to confirm a statically-derived key.

## Repro
Binaries + source oracle in the session scratchpad `bench/` (isolated dirs, never executed).
`triage.py extract <path>` then `triage.py ask <proj> "<q>" --models lms:qwen3-coder-30b-a3b-instruct-mlx --turns N --save <name>`.
Projects: `crackme0x01-575b6ad1` (elf/x86_64), `crackme0x05-df55c897` (elf/x86_64),
`crackme0x05.arm.exe-e8b9faa4` (pe/arm), `Flare-On_start_2015.exe-a0b3e6ab` (pe/x86_64).
