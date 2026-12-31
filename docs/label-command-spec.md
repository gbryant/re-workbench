# `label` — a first-class command for automated whole-binary function naming

Status: **IMPLEMENTED 2026-11-11** (all phases A–E; `cmd_label` + engine in `triage.py`,
verified on `CrackMe3`). This doc is the design of record. Target file: `triage.py` (one file,
stdlib-only, py3.9+, macOS).
Complements the project-centric UI plan; depends only on things that already exist
(the names overlay, the INDEX/layout call graph, the agent runner, the read-only tools).

## 1. Motivation — split the two jobs `--scout` conflates

`ask --scout <spec>` (triage.py:2645) runs **one** read-only agent (default 20 turns,
`--scout-turns`) that happens to own a `name` tool (`SCOUT_TOOLS`, triage.py:2373) and is
told to work bottom-up (`SCOUT_SYSTEM`, triage.py:2375). Structurally it is *recon for a
specific question*: the user's `q` drives what it reads, 20 turns cover a sliver of a big
binary, and naming is a byproduct — there is no coverage model, no frontier, and no
guarantee a function's callees are named before it is.

That conflates two different jobs:

- **Question-scoped recon** — ephemeral, scoped to `q`, feeds the strategist/executor.
  `--scout` is the right shape for this; keep it.
- **Whole-binary labelling** — persistent, coverage-driven, resumable, worth its own
  budget and controls. This should be a command like `extract`.

`label` is the automated counterpart to the manual `name` CLI (triage.py:1463). It writes
the **same** `names.json` overlay, so `export-names` (triage.py:1533) and every later
`read_fn`/`ask` read benefit immediately. `--scout` stays as per-question recon; the two
share the agent machinery but have different objectives and budgets.

## 2. What already exists (build on, don't reinvent)

- **Overlay** (`names.json`, triage.py:763–833): keyed by canonical VA (hex string); each
  entry is `{name, source, ts, note?, confidence?}`. `set_name(...)` already takes
  `source=` and `confidence=` and guards human names from non-human clobber unless
  `force`. `_name_comment` already renders `source confidence` into tool comments.
- **Call graph + signals** (`INDEX.tsv`, parsed at triage.py:659): every function row is
  `addr, size, name, callers, callees, lines, tags, imports`. So **callers/callees and the
  import list are already on disk** — the graph and the anchor signals are deterministic;
  the model only needs to *name*, not discover structure.
- **Tags** already computed: `objc | str | big | ext-call | objc-gap` (+ `thunk`,
  `nodecomp`, `skipped`). These are the isolation signals, pre-labelled.
- **Agent runner** `run_agent(...)` and the read-only toolset (`READONLY_TOOLS`), the model
  resolver `resolve_models`, and `Tree.names()` (triage.py:1925) which lazy-loads the
  overlay into reads.

## 3. The strategy — anchors, then call-tree propagation to a fixpoint

The isolation-vs-call-tree distinction is the core of the design.

### Tier 0 — anchors (isolation, high confidence)

Functions nameable from their own body, independent of neighbors. Candidate set and
cheap pre-scoring come straight from `INDEX.tsv` (no model needed to *find* them):

- `ext-call` / non-empty `imports` → named by what they call
  (`CCCrypt`→`aes_*`, `SecKeyRawVerify`→`verify_*`, `open`/`read`→`io_*`).
- `str` tag → embedded diagnostic/format/log strings, selector names.
- distinctive constants / magics / syscall numbers / crypto tables (via `read_data`).
- `thunk` / tiny `size` → wrappers, getters/setters.

These are named first, in parallel, high `confidence`. They become the fixed points the
propagation reasons from. A quick `--anchors` pass is therefore mostly deterministic
candidate selection + one cheap LLM naming call per batch.

### Tier 1+ — propagation (call-tree, lower confidence)

Functions with no internal tells; identity comes from position in the graph:

- **bottom-up:** name a caller from the set of (already-named) callees it orchestrates —
  "calls `aes_init`→`aes_crypt`→`hmac` ⇒ `encrypt_blob`".
- **top-down:** name a callee from the caller's resolved role and the arguments/strings
  flowing into it — "`parse_license` passes this the text before `@` ⇒ `extract_user`".
- **iterate to a fixpoint** (or budget): each newly-named function re-enables its
  neighbors on the frontier; re-scan until a pass yields nothing new.

The payoff of this order — and the reason the 20-turn one-shot can't match it — is that by
the time the model is asked about a context-dependent function, its neighbors already read
as `encrypt_blob`/`extract_user` instead of `sub_1000`. Name quality compounds.

## 4. Coverage model / scheduler

A deterministic driver around the model calls (this is the part a standalone command
unlocks and the agent-in-a-flag lacks):

- Build the call graph from `INDEX.tsv` (`callers`/`callees` columns).
- Track per-function state: `named?`, `source`, `confidence`, and whether it is on the
  **frontier** (unnamed but has a newly-named neighbor).
- Worklist passes:
  1. **anchors**: score Tier-0 candidates, name in batches.
  2. **propagate**: process the frontier — a function becomes nameable once ≥K of its
     callees (bottom-up) or its caller (top-down) are named above a confidence floor.
     Repeat until fixpoint or `--budget` exhausted.
- Idempotent & **resumable**: state is derived from the overlay + index each run, so you
  can run `--anchors` now and `--from <addr>` later; re-runs only touch what's unnamed or
  below `--min-confidence`.

## 5. Engine — batching and the neighborhood prompt

Do **not** feed one function per model turn. For each target, assemble a compact
*neighborhood* context deterministically and ask for a structured result:

- the target's decompiled body (`read_fn`) + its `tags`/`imports`,
- its callees and callers **with their current names** (resolved from the overlay),
- any strings/constants it references (`read_data` for key blobs).

Model returns a JSON array of `{addr, name, confidence, note}`. Batch several targets per
call to amortize latency. Reuse `run_agent` plumbing but with a dedicated, tool-light
`LABEL_SYSTEM` (the engine supplies context; the model mostly *decides names*, optionally
calling `read_fn`/`read_data`/`callers`/`callees` to disambiguate). Driver `model` is a
fast non-reasoning coder (default the same workhorse `--scout` uses); `--model` overrides.

## 6. Confidence & clobber rules

- Keep the existing human-protection in `set_name` (unconditional — even `--relabel` never
  overwrites a human name). **Monotonic rule for automated sources:** a propagated name must
  not overwrite an existing automated name of **higher** confidence. `--relabel` lifts the
  monotonic rule (not the human rule) for a deliberate re-pass.
- **Confidence is engine-derived, not the model's self-rating** (`evidence_confidence`). The
  coder is systematically overconfident (it stamps 0.8–0.95 on everything, including wrong
  names), so trusting it makes `--only low-conf` useless. Instead the stored value is
  `min(model, evidence)`, where evidence = **grounding strength**, which is what actually
  predicts correctness here:
  - calls real external APIs / holds strings / thin wrapper → **0.8–0.85** (anchored in
    something concrete);
  - pure arithmetic **leaf** → **0.55** (the shape is visible — a rotate/hash/checksum — but
    the exact named variant is a guess; this is precisely where the model hallucinates
    `djb2`/`crc8`);
  - named via **propagation** → `0.50 + 0.35 × (named-callee ratio)` (trust scales with how
    complete the callee context was).
  Noise imports (`___stack_chk_fail`, `_objc_autorelease*`) are filtered so they don't count
  as grounding. The prompt also instructs the model to name by **shape** (`rotate_left`,
  `hash32`, `checksum16`) rather than guess a specific algorithm when nothing grounds it —
  which improves accuracy too. Net: confidence means "grounding strength / reviewability," a
  stable structural property; `--only low-conf --min-confidence 0.7` selects exactly the
  ungrounded/inferred names for a second (e.g. reasoning-model) pass.
- `--dry-run` proposes `{addr,name,confidence,note}` without writing (but still builds the
  in-memory overlay so later batches get named-neighbor context), so a big pass can be
  reviewed before it lands.

## 7. Command surface

```
label <project>                 full pass: anchors, then propagate to fixpoint (budgeted)
label <project> --anchors       Tier-0 only — fast, high-confidence, no call-tree
label <project> --from 0xADDR   label only the call subtree under a root (one feature)
label <project> --around 0xADDR a function + its named neighborhood
label <project> --only unnamed  refine; --only low-conf revisits weak names
label <project> --passes N | --to-fixpoint | --budget <model-calls>
label <project> --min-confidence 0.5
label <project> --relabel       allow overwriting automated (not human) names
label <project> --dry-run       propose, don't write
label <project> --model <spec>  override the driver model
```

Resolution reuses `resolve_project` (project-centric plan) — bare name, no auto-extract.
Writes the overlay via `set_name(..., source="label", confidence=...)`.

## 8. Integration

- **Overlay / export**: unchanged path; `export-names` and `names` (triage.py:1446,1533)
  render `label`'s output like any other. `source="label"` distinguishes it from
  `human`/`llm`/`heuristic` in comments and in `names` listing.
- **`ask` reads**: `Tree.names()` already overlays names into `read_fn`/`list_fns`, so a
  prior `label` run makes every later `ask` legible with no extra wiring.
- **`--scout`**: unchanged in purpose (per-question recon). Optionally, `ask` gains a note
  that for broad legibility you `label` first. Do **not** fold `label` into `ask`.

## 9. Implementation phases (sequenced; tool keeps working each step)

- **A. Scheduler + graph + overlay plumbing (no model):** parse `INDEX.tsv` into a graph;
  implement coverage state, `--from`/`--around` scoping, `--dry-run`, reporting. Wire
  `source="label"` and the monotonic-confidence guard into `set_name`
  (add an `allow_lower=False` kwarg; human guard stays). Parse-check + unit test on a
  small project. No naming yet — prints the plan (which functions, in what order).
- **B. Anchor tier:** deterministic Tier-0 candidate selection from tags/imports + one
  `LABEL_SYSTEM` batch naming call; `label --anchors` end-to-end. This alone is useful on a
  big binary.
- **C. Propagation:** frontier loop (bottom-up then top-down), neighborhood prompt,
  fixpoint/`--budget`. Full `label <project>`.
- **D. Refinement passes:** `--only low-conf|unnamed`, `--relabel`, confidence decay.
- **E. Wiring & docs:** argparse subcommand + dispatch; module docstring command list;
  `ctf/README.md` note; update `names-overlay-feature` memory.

## 10. Reporting (what a standalone command should print)

Per run: anchors found, propagation rounds to fixpoint, total named / coverage %,
remaining unnamed **leaves** vs **internal**, count by confidence band, and (on `--dry-run`)
the proposed table. So you can see whether a second pass or a `--from` scope is warranted.

## 11. Verification

1. `label CrackMe --anchors --dry-run` proposes names for the import/string functions;
   confirm the crypto/entry anchors are caught and addresses cite real functions.
2. `label CrackMe --anchors` writes them; `names CrackMe` shows `source=label` + confidence;
   `export-names CrackMe --fmt ghidra` renders.
3. `label CrackMe` (full) raises coverage; a context-only function (named only via its
   named callees) gets a sensible bottom-up name; re-run is idempotent (no churn).
4. `label CrackMe --from <feature-root>` labels only that subtree on a large binary.
5. Human-name protection holds (a `name` CLI name is never overwritten without `--force`);
   monotonic guard holds (low-conf propagation can't stomp a high-conf anchor).
6. `python3 -c "import ast; ast.parse(open('triage.py').read())"` after each phase.

## 12. Memory / docs

Update `names-overlay-feature.md` with the `label` command (anchors→propagation strategy,
coverage model, `source="label"`, confidence/clobber rules) and note the `--scout` split.
Add a one-line `label` entry to `CHANGELOG.md`.
