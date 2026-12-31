# Function-naming workflow — design spec

Status: **overlay + exporters are built** (see `names-overlay-feature`); this spec formalizes the
rest — how the LLM *decides* names, how names surface to the human and to the agent, how names
round-trip with external tools, and a `label` driver + grading harness. Written 2026-11-08,
grounded in the first eval runs against the CrackMe suite.

## 1. Goal & non-goals

**Goal.** Turn the tool into a *pre-analysis pass*: a local model reads a stripped binary and
leaves behind durable, human-grade labels (function names + one-line rationale) that make the
binary legible — in our own tree, in the `ask` agent's later reads, and exported into whatever
RE tool the human opens (Ghidra, radare2/Cutter, IDA).

**Non-goals (for now).** Variable/type/struct naming; comments beyond a one-line purpose;
decompiler-quality signature recovery. The data model leaves room for these (§7) but the first
cut is *function name + note*.

## 2. What exists (baseline)

- `names.json` overlay: `{addr → {name, source, note?, confidence?, ts}}`, keyed by VA, stamped
  with the exec sha. Provenance tags + don't-clobber-human guard.
- CLI `name` / `names` / `export-names` (ghidra/r2/ida/json), `name --from` bulk-load.
- Agent `name` tool (source=`llm`); assigned names **compound** — they show in `read_fn`,
  `list_fns`, and callers/callees during the same session.

## 3. Resolved design decisions

### 3.1 Overlay is the source of truth; never mutate the Ghidra export
The `tree/` export is a build artifact (regenerable, cached). Names live *beside* it in
`names.json`, never baked into `fn/*.c`. Everything else is a **rendered view** of the overlay.
This keeps re-extract cheap, makes names diffable, and lets one overlay target many tools.

### 3.2 Two ways names reach a reader
- **The `ask` agent** already sees names at read time (live annotation). Keep that.
- **A human reading files** (`cat tree/fn/0x….c`) sees nothing today. Add a **materialized
  view**: `export-names --format tree` writes `tree.named/` — a copy of `fn/`, `INDEX.tsv`, and
  call listings with `FUN_<addr>` rewritten to the assigned names (and the note as a header
  comment). It's regenerated on demand and git-ignored; the canonical `tree/` stays pristine.
  (Cheaper interim: a `read <proj> <addr>` CLI that prints one function with the overlay applied.)

### 3.3 Names round-trip with external tools (import-back)
A human will rename things in Ghidra/Cutter; we must be able to pull those back so the overlay
stays the master copy.
- **Export** already covers out-bound.
- **Import**: `import-names <proj> --from <file> [--source human]`, accepting:
  - our `json` overlay (round-trips),
  - radare2 `aflj` JSON (parse `name`/`offset`),
  - a Ghidra dump produced by a shipped headless script (`DumpSymbolsScript` → `addr,name` JSON).
- **Merge semantics**: imported `human` names win over `llm`; same-source imports overwrite;
  every import records `source` and `ts`. An import never silently drops a name not mentioned in
  the incoming file (merge, not replace) unless `--replace`.

### 3.4 Naming order & context (the thing that makes names good)
Name **bottom-up** (callees before callers): a function is far easier to name once the things it
calls are named. Concretely, a full pass walks functions in reverse-topological order of the call
graph (leaves first; break cycles by address). For each function the model is given:
- the pseudocode (and, on request, the disassembly),
- **callees with their already-assigned names/notes** (the compounding win),
- callers (addresses + names) for purpose context,
- **strings and data constants it references** — see the eval finding in §6; the model must be
  pushed to *read* constant bytes, not guess them,
- its cached one-line `summary` if one exists.

### 3.5 Two naming surfaces
- **Ad-hoc** (exists): the `ask` agent calls `name` opportunistically mid-investigation.
- **Systematic**: a new **`label` driver** (§5) that walks the whole binary, one model call per
  function, resumable and cached — the `summarize` of naming. This is what you run to pre-label a
  fresh stripped target before opening Ghidra.

### 3.6 Confidence, renaming, conflicts
- `confidence` ∈ [0,1] stored per name; low-confidence names export with a `?` suffix option
  (`--min-confidence` to filter an export).
- Re-naming the same addr updates in place (new `ts`); history is not kept in v1 (git covers it).
- Name **collisions** (two addrs, same chosen name): the exporter disambiguates on emit by
  appending `_<addr suffix>` so the target tool never rejects a dup; the overlay keeps the raw name.

### 3.7 Trust model
LLM names are *suggestions*. They never overwrite human names without `--force`. Exports tag
provenance in the comment (`[triage:llm 0.7]`) so a human in Ghidra sees at a glance what to trust.

## 4. Address stability
Names key on VA, valid only for the exact binary (overlay stores `exec_sha`; exports/imports
refuse a mismatch). A rebuild shifts addresses and orphans the overlay — acceptable for CTF
targets; for real targets a later version could re-anchor by a content hash of each function's
bytes (so names survive minor rebuilds). Out of scope for v1; note it.

## 5. The `label` command (new)

```
triage.py label <proj> --model coder [--order bottom-up|entry|size]
                       [--only FUN_regex] [--min-size N] [--max-functions N]
                       [--disasm] [--resume] [--overwrite-llm]
```

- One model call per function, **system prompt** asking for exactly: `NAME: <ident>` and
  `NOTE: <≤12 words>` (parsed like `summarize`'s structured output), plus an optional
  `CONFIDENCE:`. Reject/renatttempt on an empty or non-identifier name.
- Context assembled per §3.4; **bottom-up** default so callee names are already in hand.
- Writes straight into the overlay (`source=llm`), skipping human-named addrs unless
  `--overwrite-llm`. Resumable: a function already `llm`-named this run is skipped under `--resume`.
- Prints a summary (named N/total, mean confidence) and the `export-names` hint.
- Mirrors `summarize`'s caching/transcript conventions so `bench`-style multi-model comparison
  is possible later.

## 6. Grading harness (eval)

For the CrackMe suite we have ground-truth maps (e.g. `ctf/CrackMe3.md`). Add:

```
triage.py label-score <proj> --truth ctf/CrackMe3.truth.json
```

- `truth.json`: `{addr → {name, aliases[], role}}`.
- Metrics: **coverage** (addrs named / gating-addrs named), and **name quality** — exact/alias
  match, plus a cheap semantic check (token overlap, or an LLM-judge pass scoring 0–2 per name
  against the truth note). Report per-role (gate vs noise) so we see if the model finds the needle.
- This doubles as a model-vs-model benchmark for picking a labeling model.

### Eval finding that shapes this (2026-11-08, qwen3-coder-30b)
- **CrackMe1 (patch):** full pass — autonomously `write_patch` + `build_patch`, build prints the flag.
- **CrackMe2 (keygen):** fail. It read the LCG *constants* correctly but **hallucinated the `kx`
  key array** (guessed `01 02 … 08`) instead of reading the data bytes, and **missed the rolling
  XOR**. Lesson: the model reconstructs plausible structure but does **not reliably read constant
  data**. Two concrete asks fall out:
  1. The labeling/solve context must **surface the bytes of referenced data symbols** (a
     `read_data`/`bytes-at-symbol` affordance), not make the model remember to `patch_info` them.
  2. Grading must check constants, not just prose — a model can sound right and be wrong.
- **CrackMe3 (labeling):** good — 20/22 functions covered and the whole validation spine named
  correctly (`validate`, `normalize`, char decode, rotates, checksum, flag, fnv). Weak on the two
  bespoke derive functions and the decorative CRC/Galois pair (conflated), missed 2 trivial
  helpers. **CrackMe3 (solve):** fail — right high-level structure but a bogus serial, and its
  fallback bypass placed `mov w0,#1; ret` mid-function (after the prologue) so the build hangs.
  Confirms actions 1–2 above. Full writeup: `docs/eval-2026-11-08.md`.

## 7. Data model forward-compat
Keep `names.json` schema at `1`; it already tolerates extra keys. Reserve, for later:
`vars` (per-function local renames), `type` (a signature string), `comment` (multi-line), and a
`kind` field on each entry (`function|data|label`). Exporters gain matching sections; r2/Ghidra
both support data labels and comments, so the mechanism generalizes without a schema break.

## 8. Milestones
1. **`label` driver** + structured parse + bottom-up context (§5). ← next build
2. **`read_data` affordance** (bytes at a data symbol/addr) for agent + label context (§6 lesson).
3. **Materialized `tree.named/` view** + `read <proj> <addr>` (§3.2).
4. **`import-names`** (json, r2 aflj, Ghidra dump script) (§3.3).
5. **`label-score`** grading + a truth file per CrackMe (§6).
6. Later: variables/types/comments (§7); content-hash re-anchoring (§4).

## 9. Open questions for you
- **Materialized view vs. a `read` command** — do you want the rewritten `tree.named/` on disk
  (nice for grep/opening in an editor), or is at-read annotation enough and we skip the copy?
- **Labeling order** — bottom-up is my default; do you ever want entry-first (top-down) for a
  "what is this program" pass before the detail pass?
- **LLM-judge in grading** — OK to spend model calls on scoring name quality, or keep grading to
  mechanical exact/alias/token match?
- **One model or a pipeline** — should `label` support a cheap model for a first pass and a
  stronger one only for low-confidence functions?
