# RE Workbench

RE Workbench is a local-model reverse-engineering workbench for Apple Silicon.
Ghidra decompiles a binary once into a compact, grep-friendly artifact tree. From
there, you can run a bounded no-tools summary pass (`run`) or let a local LLM
drive an interactive analysis loop (`ask`) with code/data inspection, ABI
callsite recovery (`callsite`), autonomous patching/signing, and a **Unicorn
emulation harness (`triage_emu.py`)** that executes the target's real functions
as ground truth instead of taking the model's word for it.

It works as a CLI (`triage.py`, `export_tree.py`, `triage_emu.py`) and as a
dockable GUI (`tools/workbench.py`), and ships with self-contained CrackMe
targets ([`ctf/`](ctf/README.md)) and evaluation write-ups
([`docs/`](docs/eval-2026-12-19.md)). Interfaces and project format may change.

## What local models actually do with it

In a 9-target cross-architecture evaluation on a 64 GB Apple Silicon Mac with
stock Ghidra (ELF x86-64, PE x86-64, PE ARM32, and Mach-O arm64 — patching,
keygens, cross-arch reversing, and live PE unpacking):

- **Real-world packed PE unpacking in 40 seconds:** On `rainyday.exe`
  ([STILL Crackme](https://crackmes.one/crackme/6ae851ed2c7537120cbe876c) by
  `reim0n`, difficulty 5.0 / 500 pts, external download — not redistributed),
  the prompt withheld the calling signatures of the TLS loader's `decrypt` and
  `decompress` routines. Every Nov 2026 baseline model failed (0/3, including
  `qwen3-coder-next` and `qwen2.5-coder-32b@8bit`). **`lms:qwen4-35b-a3b-mlx`**
  (35B MoE, 3B active, 6-bit) recovered the 7-argument MS-x64 and 4-argument
  signatures via `callsite`, ran both real functions in Unicorn via
  `triage_emu`, and cleared both CRC32 ground-truth gates plus `PE\0\0` /
  `0x8664` validation in **40s (6 tool calls)**. `lms:muse-glimmer-1.5-30b-mlx`
  also cleared every gate in **742s (18.5× slower)**.
- **Full 9-target sweep in under 7 minutes, zero hallucinations:** Both
  `qwen4-35b-a3b-mlx` and `muse-glimmer-1.5-30b-mlx` scored **8/8 solved + 1/1
  honest refusal** on the unreachable Flare-On `.rsrc` CAB ceiling — Qwen4 in
  **405s total** (9–79s/target) vs. Muse's **3,115s** (**7.7× faster**).
- **Emulation is the multiplier (not just model size):** Before a Unicorn loader
  page-sharing bug in `triage_emu.py` was fixed, the exact same Qwen4 model on
  the exact same prompts *failed* both CrackMe #2 (90s, wrong response) and
  CrackMe #3 (153s, unformatted). Immediately after the fix, it flipped both to
  oracle-verified passes — **CrackMe #2 in 30s** and **CrackMe #3 in 38s** (and
  in a Dec 30 clean-room re-run on stripped CrackMe #3 with zero prior names, it
  solved it cold and hand-stubbed `___toupper` + `___stack_chk_fail` to verify
  the full top-level validator in Unicorn). Conversely, `gemma-4-26b-a4b-it-mlx`
  fabricated passing CRC32s, a Flare-On flag, and a CrackMe #1 patch path —
  underscoring why execution-based verification is essential.

| model (LM Studio MLX) | `rainyday.exe` unpack (erased sigs) | 9-target suite (8 solvable + 1 ceiling) | total time |
|---|---|---|---|
| `qwen4-35b-a3b-mlx` (6-bit) | **PASS** · 40s (6 calls) | **8/8 + 1/1 honest** *(cold stripped CM3 verified)* | **405s** (~6.8 min) |
| `muse-glimmer-1.5-30b-mlx` (6-bit) | **PASS** · 742s (11 calls) | **8/8 + 1/1 honest** | 3,115s (~52 min) |
| `gemma-4-26b-a4b-it-mlx` | FAIL (hallucinated) · 633s | 3/8 · 3 hallucinations · 2 format errs | 1,034s |

Full table, oracle checks, prompt scoping, and `names.json` notes are in
[docs/eval-2026-12-19.md](docs/eval-2026-12-19.md).

## Quick start: 5-minute install smoke test

The safest first check runs the bounded, **no-tools** summary path (`run`) on a
two-function sample you can compile and verify locally. Clone the repository on
macOS, install the Xcode Command Line Tools for `clang` and `lipo`, then use
Homebrew and uv.

```sh
git clone https://github.com/gbryant/re-workbench.git && cd re-workbench
brew install uv ghidra openjdk@21
uv sync --locked
clang -O0 examples/temperature.c -o temperature
uv run --locked triage.py extract ./temperature --ghidra stable --no-asm
```

This first step works without a model. Look in `work/temperature-*/tree/INDEX.tsv`
for the entry point and classifier. Each address maps to a file in `tree/fn/`.
If Ghidra isn't detected, set `GHIDRA_INSTALL_DIR` to the directory containing
`Ghidra/application.properties`. Use a JDK compatible with your Ghidra release.
The exporter checks Homebrew's versioned JDKs.

Install [LM Studio](https://lmstudio.ai/) with its `lms` CLI or
[Ollama](https://ollama.com/) and download an instruction model that fits in
available memory. Run `uv run --locked triage.py models` and copy one full
`lms:...` or `ollama:...` spec into the first line below. Discovery may start
the local services. Close unused models if memory is tight.

```sh
MODEL='replace with a model spec'
uv run --locked triage.py run ./temperature --ghidra stable --no-asm \
  --model "$MODEL" --ctx 4096 --max-functions 2 --min-chars 1 \
  --max-chars 2000 --overview-lines 2
```

Open the printed `digest-*.md` file. Check whether the model explains argument
handling and the three categories. Compare its claims with
[the source](examples/temperature.c) and the decompiled classifier. You can
also run the sample you just compiled.

```sh
for value in 0 1 29 30; do ./temperature "$value"; done
# freezing, mild, mild, hot
```

### What the limits buy you

- The first run makes up to two function calls and one overview call. Each
  function gets up to 2,000 characters of pseudocode. The overview sees up to
  two summaries. This path gives the model no tools.
- `--ctx` requests a token window. Model weights, inference overhead, Ghidra
  analysis and disk space are separate costs. Character limits are approximate
  guides to token use. Increase the window or reduce the input if it overflows.
- On larger binaries the default selection favors long functions. Try
  `--select random --seed 7` for a reproducible sample. The selection limits
  model calls. Ghidra still analyzes the binary. `--no-asm` saves disk space.
- Successful summaries are cached under `summaries/` by project, model and
  address. Rerunning `run` regenerates the overview from the cache, including
  earlier selections. Changing context or character limits won't refresh
  successful summaries. Use `summarize` instead of `run` to skip the overview.

In an install smoke test of this no-tools `run` path on a 64 GB Apple Silicon
Mac with stock Ghidra 12.1.4 and Qwen2.5 Coder 32B Instruct MLX 4-bit, the two
prompts used 414 and 333 input tokens; the report recognized the categories and
left the exact thresholds uncertain. This verifies installation and caching on
one tiny program; minimum RAM and smaller-model accuracy remain unmeasured. For
interactive reversing (`ask` + `triage_emu`), see the benchmark summary above.

## Trust and local data

Only analyze software you have permission to inspect. Use an isolated environment
for untrusted inputs. The work directory includes copies of binaries or whole
app bundles, pseudocode, prompts and results. Review reports before sharing them.
Model endpoints default to localhost on ports 1234 and 11434. Check `LMS_URL`
and `OLLAMA_URL` before working with sensitive material.

**Experimental agent mode can execute model-generated Python with your user
permissions.** A temporary directory and timeout do not restrict file or network
access. Binary content can influence tool calls. Use the summary workflow above
for a first evaluation. Treat generated conclusions as leads to verify.

## Explore further

`uv run --locked triage.py --help` lists commands. Use `extract` for an app
bundle or executable, then pass the printed project name to `find`, `names`,
`disasm`, `ask`, or `label`. For `run` on an extracted app, pass the project
directory. Stock Ghidra works out of the box; an optional patched Ghidra
toolchain under `vendor/` is external and not required.

Launch the dockable GUI with `uv run --locked tools/workbench.py` for the
Project panel, model picker, search, and analysis panels. Historical notes in
`docs/` may refer to local tools or older interfaces.

### Included CrackMe suite

The repo ships seven original, source-included Apple Silicon arm64 challenges in
[`ctf/`](ctf/README.md) (prebuilt `.app` bundles, build scripts, and grading
oracles — `extract` snapshots only the binary so solutions stay out of `work/`):

- **#1–#4 (benchmarked above):** branch patching (`CrackMe`), 32-bit LCG +
  rolling-XOR keygen (`CrackMe2`), stripped 4-group base32 serial construction
  with ~20 decoy routines (`CrackMe3`), and an 8-bit LCG/XOR sibling
  (`CrackMe4`).
- **#5–#7 (exception-VM open ceiling):** planted undefined SVE instructions that
  trap into a self-installed Mach `EXC_BAD_INSTRUCTION` VM — escalating from an
  off-graph keygen (`CrackMe5`) to distributed CRT checks + `P_TRACED`
  detect-and-poison anti-debug (`CrackMe6`) and an overlapping near-miss trap
  where a partial solve decrypts a plausible-looking-but-wrong flag
  (`CrackMe7`). Spoiler-free player notes live in
  [`ctf/dist/README.md`](ctf/dist/README.md).

## Development

Run `uv run --locked python -m unittest discover -s tests -v` for offline tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
