# Changelog

## 0.1.0 (2026-12-30)

- Added a two-function demo (`examples/temperature.c`) and bounded local-model walkthrough.
- Read selected pseudocode on demand and skip model loading for fully cached summaries.
- Scoped model cleanup to the selected backend and removed the overview's minimum subsystem count.
- Added offline tests for model selection, summary retries, caching and parser behavior.
- Documented the Dec 2026 9-target cross-architecture eval (`docs/eval-2026-12-19.md`),
  including `qwen4-35b-a3b-mlx` results and clean-room stripped CrackMe3 verification.
- Licensed under Apache-2.0.

## Development history

Informal running log of what `triage.py` can do, newest first. Capability-oriented —
meant as a quick overview so you don't have to `--help` every command. The interface is
still fluid and may change between sessions; this is not a stable spec. A proper
runbook/cookbook comes later, once the surface settles.

Attribution note: dates are session dates, not release tags.

---

## 2026-12-17 – 2026-12-30 — Unicorn emulation (`triage_emu`), `callsite`, and Qwen4 9-target eval

- **Unicorn emulation-diff harness (`triage_emu.py`) + loader fix:** Maps an
  extracted binary at its real addresses so `run_python` can execute the binary's actual
  functions as ground truth (`emu.load()`, `e.call(...)`). Fixed the page-sharing loader
  bug that zeroed overlapping Mach-O/ELF `.text`/`__const` pages, added AArch32 (`aapcs32`)
  support, and declared `unicorn` in `pyproject.toml`.
- **`callsite` ABI signature recovery:** Inspects register/stack setup right before calls
  to a function so models can recover erased calling conventions without guessing.
- **9-target cross-architecture eval (`docs/eval-2026-12-19.md`):**
  - `lms:qwen4-35b-a3b-mlx` cleared **8/8 solvable targets + 1/1 honest refusal** in **405s**
    total (9–79s/target), including unpacking `rainyday.exe` (STILL Crackme, erased
    signatures) via Unicorn through both CRC32 gates in **40s (6 calls)** where all Nov 24
    baselines failed (0/3).
  - Clean A/B proof of the emulation loader fix: the same Qwen4 model flipped CrackMe2
    (90s FAIL → 30s PASS) and CrackMe3 (153s FAIL → 38s PASS) once `.text` mapped cleanly.
  - Dec 30 clean-room verification confirmed Qwen4 solves stripped CrackMe3 cold with zero
    `names.json`, producing 3 valid serials and hand-stubbing `___toupper`/`___stack_chk_fail`
    to verify `validate_serial` end-to-end in Unicorn.
  - `lms:muse-glimmer-1.5-30b-mlx` matched 8/8 + 1/1 honest (3,115s, 7.7× slower);
    `lms:gemma-4-26b-a4b-it-mlx` went 3/8 with 3 fabrications and 2 tool-format failures.

---

## 2026-11-11 — `label`: automated whole-binary function naming

A first-class command (the automated counterpart to the manual `name` CLI) that names a
project's placeholder `FUN_*` functions by itself, writing the same `names.json` overlay
(so `names`/`export-names` and every later `ask`/`read_fn` pick it up for free).

- **Strategy (two tiers):** *anchors* first — functions nameable in isolation (they call
  imports, hold strings, or are leaves) — then *call-tree propagation*: a function is named
  once its callees/callers are named, iterated to a fixpoint. Bottom-up order means a
  high-fanout function like a serial validator is named *after* its helpers, so it sees real
  names instead of `sub_*`. The call graph and the anchor signals come straight from the
  existing `INDEX.tsv`; the model only decides names.
- **Coverage-driven & resumable:** re-runs only touch what's unnamed (or below
  `--min-confidence`); idempotent. Writes `source="label"` with a confidence per name.
- **Its own controls:** `--anchors` (Tier-0 only, fast), `--from 0xADDR` (just the call
  subtree of one feature), `--around 0xADDR`, `--only unnamed|low-conf`, `--relabel`,
  `--dry-run` (propose without writing), `--plan` (print the anchor/propagation schedule with
  no model at all), `--batch`, `--budget`, `--model`.
- **Calibrated confidence (engine-derived, not the model's):** the coder self-rates everything
  0.8–0.95, so the stored value is `min(model, evidence)` where evidence = grounding strength —
  imports/strings/thin-wrapper → high (0.8–0.85), a pure-math leaf whose exact identity is a guess
  → medium (~0.55), propagation → scaled by how much named-callee context it had. The prompt also
  tells the model to name by *shape* (`rotate_left`, `hash32`, `checksum16`) rather than guess a
  specific algorithm when nothing grounds it. So `--only low-conf --min-confidence 0.7` surfaces
  exactly the functions worth a second (e.g. reasoning-model) pass.
- **Guards:** human names are never overwritten (even with `--relabel`); a weak guess never
  overwrites a stronger automated name (monotonic).
- `--scout` on `ask` is unchanged — it stays per-question recon; `label` is the persistent
  whole-binary namer. Spec: `docs/label-command-spec.md`.
- Verified on the stripped `CrackMe3` naming sandbox (22 anonymous fns): `--plan` schedules
  leaves→callers correctly; a full pass names 22/22 in ~5 batches (~15s on
  `qwen3-coder-30b`), with the functional roles (validate, base32 decode, normalize,
  checksum, hex, reverse, banner) largely right. `--anchors` alone covers 72%, leaving
  exactly the 6 propagation-only internals.

## 2026-11-10 — reusable code auto-extraction

`ask` now **always** pulls generated code out of a run so you never have to dig through
transcripts to reuse it.
- Every `run_python` snippet the executor *ran* (pulled from the structured tool-call args,
  not scraped from prose) + every fenced `python` block quoted in a FINAL answer are written
  as individual `.py` files.
- Lands in the run dir: `ask/<timestamp>/code/<model>-<label>.py` (always, every run).
- For a saved/named question, also mirrored to `answers/<name>.code/` next to the answer.
- Each file carries a provenance header: question, model, run id, whether it was executed, and
  a preview of its stdout — so a reused snippet arrives self-documented ("this is the script
  that produced the answer, and here's what it printed").

---

## 2026-11-09 — cross-arch ingest, run_python, data blobs, local-reasoning support

### Analyze binaries from any architecture
`extract` is no longer macOS/Mach-O-only — it ingests **foreign ELF and PE** binaries for
any architecture Ghidra supports (x86-64, arm64, ARM, MIPS, i386, …).
- Auto-detects container format (`macho | elf | pe | raw`) and arch, recorded in the manifest.
- The static path (extract → Ghidra → `ask`) is arch-agnostic; the macOS-only steps
  (codesign, entitlements, lipo-thin, `build`/sign) simply don't apply to foreign binaries.
- Proven on ELF x86-64, **stripped** PE ARM, and PE x86-64.
- **Golden rule:** foreign/downloaded binaries are untrusted — isolated dirs, **never executed**,
  only read statically by Ghidra; answers graded against an oracle or by reimplementing the check.

### The agent can run code — `run_python`
Models get a sandboxed Python tool: `run_python {"code": "..."}` runs a snippet and returns
stdout/stderr, so the agent **computes** a keygen / LCG / hash / decrypt instead of doing
byte arithmetic in its head.
- Sandboxed: isolated interpreter (`-I`), throwaway temp cwd, minimal env, 10s timeout,
  4000-char stdout cap. No network, no binary, no project access — pure compute.
- Biggest single capability jump: flipped CrackMe2 FAIL→PASS for multiple local models. The
  wall was arithmetic *execution*, not comprehension — so we gave the agent a calculator
  rather than dumbing down the target.

### Feed a data blob to the agent — `ask --data <file>`
`ask <proj> "<q>" --data <file>` copies a raw blob into the `run_python` sandbox as read-only
`data.bin`, so model code can `open('data.bin','rb')`.
- Unblocks cryptanalysis / byte-work on data that **isn't** the decompiled binary: firmware
  images, encrypted resources, packed payloads.
- Hybrid flow: the extracted project supplies the Ghidra tree (find the key/routine); the
  attached blob supplies the bytes (decrypt/verify).

### Local reasoning models actually run now
Hardening so `<think>`-style models (qwen3.x, GLM, DeepSeek-R1-style) are usable, not just
the non-reasoning coder models:
- Fixed phantom `@quant` model variants that reported as loadable but weren't.
- Per-turn token budget auto-retries (1500 → 8000) on truncation, so a thinking model reaches
  its ACTION instead of dying mid-`<think>`.
- Runaway guard benches non-convergent models instead of burning ~250s/turn on each.
- Tolerant tool-call parser handles bare hex literals (`0x…`) and un-wrapped args.
- Added Qwen3.6-27B as a converging reasoning solver / pipeline strategist.

### Scout / strategist / executor pipeline
`ask` can run a three-stage pipeline via `--scout <model>`, `--planner <model>`,
`--planner-tools`:
- **scout** (non-reasoning) maps the binary with read-only tools + `name` — recon doubles as
  the naming pre-pass (labels persist via the names overlay).
- **strategist** reasons over the scout summary (no tool loop → can't run away), emits a brief
  + optional draft `run_python`.
- **executor** solves, told to *run and verify* the draft code before committing to an answer.

### Benchmarked
- Public cross-arch benchmark (IOLI floor/core on x86-64 ELF **and** stripped ARM PE — both
  PASS; Flare-On ceiling = honest FAIL, no hallucination). See `docs/bench-public-challenges.md`.

### Known gaps (noted, not built)
- **PE `.rsrc` / CAB / overlay extraction** — the export surfaces code/strings/imports/data
  sections but no embedded resources; the Flare-On flag lived in an embedded CAB and was
  unreachable.
- **Deterministic crypto pre-processing** (entropy pass, FindCrypt/capa-style constant+behavior
  scan, xortool/bbcrack-style blob analyzer). See `docs/cryptanalysis-tools-landscape.md`.

---

## Earlier — project-centric workflow (baseline this log starts from)

The tool is organized around a **project** = `work/<name>-<sha8>/`, created by `extract` and
addressed by bare name, so later commands take just the project name + the action's args
(no re-specifying paths/arch/signing every time).

- `extract <app|binary>` — snapshot the app/binary, thin, Ghidra decompile-all → a project.
- `ask <proj> <question>` — models explore the tree with tools; **named questions/answers**
  (`questions/<name>.txt` → `answers/<name>.md` + transcript) with includes (`{{answer:…}}`,
  `--with`).
- `find <proj> <regex>` — search names/imports/strings/summaries (`--code` greps pseudocode).
- `patch <proj> <name> <addr> <repl>` — add an edit to a **named** patch (`<repl>` = assembly
  or hex); `patches <proj>` lists them; `build <proj> <name>` applies a patch to the snapshot
  → signed binary/app under `out/<name>/` (auto-sign, auto-`--deep`, entitlement-preserving).
- `name` / `names` / `export-names` — label functions in the project's names overlay and render
  it for Ghidra / radare2 / Cutter / IDA.
- `asm <proj> <text>` — assemble instructions to bytes for the project's arch.
- Legacy one-shot utilities retained: `bench`, `run`, `summarize`, `digest`, `thin`.
