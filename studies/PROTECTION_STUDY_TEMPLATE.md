<!--
PROTECTION STUDY TEMPLATE  (v1)

HOW TO USE
  1. Copy this file into the target's project dir as PROTECTION_STUDY.md
       cp studies/PROTECTION_STUDY_TEMPLATE.md "work/<target>/PROTECTION_STUDY.md"
  2. Fill §0–§2 per target. §3–§5 are CARRY-FORWARD scaffolding: they start
     pre-seeded from prior studies — keep what applies, add what's new, prune
     what doesn't. Over time these three sections become the cumulative toolkit.
  3. Keep the per-layer shape EXACTLY: Mechanism → How it presents → How we
     identified it → How we bypassed it → Design notes. That five-beat shape is
     what makes studies comparable and what the training corpus consumes.
  4. Fill §6 as you go (don't reconstruct at the end): every patch set, built
     variant, reversed function, and Q&A transcript is corpus/tool fuel.
  5. Rank every layer on the durability hierarchy (§4) — that ranking is the
     spine that lets studies be compared to each other.

PLACEHOLDER CONVENTIONS
  <...>            = fill in
  «guidance»       = instruction to the author; delete before finalizing
  [class]          = one of: Anti-debug | Anti-tamper | Licensing | Obfuscation |
                     Architectural | Network/Phone-home | Other
-->

# Software Protection Layers — <TARGET> Case Study

*A capabilities study dissecting <target: what it is, platform, arch>'s
protection stack, the techniques that bypassed each layer, and the design
lessons for building or evaluating protection schemes.*

> **Purpose.** Educational reference for **protection design** and **protection
> analysis**. Analyzed on <legitimacy basis — e.g. a legitimately-licensed copy
> / a CTF target / a crackme> for research. The value is the *patterns* — what
> each layer buys, how it fails, how layers compose — not a recipe against one
> product.

> **Scope & provenance.** «One line: how obtained, what was and wasn't touched,
> any legal/ethical boundary. Note what you did NOT do (e.g. "did not redistribute
> patched binaries", "no server-side attack").»

---

## 0. The one-paragraph takeaway

«Write LAST. One paragraph + one pull-quote. The single most transferable lesson
of this target: what layer actually mattered, and why (for example, "the
vault is empty — features aren't in the binary", or "nothing architectural; the
crypto was the whole wall").»

> **<The one-sentence law this target teaches.>**

---

## 1. The layered model at a glance

«One row per distinct defensive layer. "Did it stop us?" ∈ {No | Partially |
Sidestepped | Yes}. "Class" from the [class] list above.»

| # | Layer | Class | Purpose | Did it stop us? | How it fell |
|---|-------|-------|---------|-----------------|-------------|
| 1 | <name> | <class> | <what it defends> | <No/Partial/…> | <one-line defeat> |
| 2 |  |  |  |  |  |
| … |  |  |  |  |  |

«Then 1–3 sentences on the SHAPE of the stack: what most of the effort defended
vs. what actually provided the guarantee. Name the ordering insight.»

---

## 2. Layer-by-layer

Each layer follows the same structure: **Mechanism → How it presents to an
analyst → How we identified it → How we bypassed it → Design notes.**

### Layer <n> — <name>

**Mechanism.** «What it actually does, concretely. Name the APIs / instructions /
constants / data structures. Enough that a reader could recognize it elsewhere.»

**How it presents.** «The observable symptom to an analyst who doesn't yet know
the mechanism — the crash signature, the stall, the misleading clue.»

**How we identified it.** «The specific step that revealed it — the scan, the
breakpoint, the diff, the structural tell.»

**How we bypassed it.** «The method, and the variants (run-only vs debug vs
redistribute if they differ). If not fully defeated, say "partially" and what
was routed around vs. neutralized.»

**Design notes.** «What was done right, what was the weak point, and the
one-sentence *Lesson:* a defender should take away. End with `*Lesson: …*`.»

«Repeat per layer. Keep the five beats even when a beat is one line.»

---

## 3. Cross-cutting methodology (techniques that generalized)

«CARRY-FORWARD. These recur across targets — the reusable analyst toolkit. Keep
the ones used here, mark which this target exercised, add any new ones. Seeded
from prior studies:»

1. **Map before you patch.** If a checksum/guard network exists, a blind patch
   self-destructs — map which bytes are hashed by which guard, edit only
   "guard-clear" regions. «Used here? how?»
2. **Early-attach debugging.** Attach before the target installs its handlers
   (`lldb --waitfor`, break at the first instruction) to beat exception-port
   anti-debug and late-attach crashes.
3. **Call functions directly instead of running the program.** When the event
   loop is mined, drive individual functions from the debugger: allocate inputs,
   build objects, invoke, read results — isolates each check.
4. **Hash-collision over forgery.** When a *weak* integrity hash protects
   attacker-chooseable bytes, satisfy the check (search for data that is valid
   *and* hashes correctly) rather than removing it.
5. **Public-key substitution over key extraction.** For asymmetric licensing you
   can't forge, replace the embedded *public* key and become the authority.
6. **Respect embedded-string object types when patching.** `CFConstantString` /
   Swift literals store an explicit length — shortening in place corrupts them.
   Use same-length replacements; make a host unresolvable (`.invalid`) rather
   than shortening it.
7. **Resolve obfuscated cross-references at runtime.** Chained fixups / stripped
   selectors are opaque statically; read them from the live fixed-up process.
8. **Classify crypto by shape, not imports.** Hand-rolled primitives have no
   imports — recognize SHA/MD5 by round constants, RSA by schoolbook bignum +
   PKCS#1, `e=3` by square-then-one-multiply.
9. «<new technique this target taught, if any>»

---

## 4. Design playbook — building a protection scheme

«CARRY-FORWARD. Grounded "do/don't" for a defender. Keep the standing list;
append/adjust from this target's evidence.»

**Do**
- Put the valuable code behind an authenticated boundary (ship a thin/demo
  client; deliver features as an authenticated download or server-side). Make
  the local license a *gate to the fetch*, not the feature.
- Compose checks so each guards the next; isolated checks die alone.
- Hand-roll / obfuscate crypto primitives to defeat import-based triage.
- Bind to hardware; use challenge/response for offline activation.
- Jitter and repeat checks so one early bypass doesn't stick.

**Don't**
- Don't protect attacker-chooseable bytes (a substitutable key) with a *weak*
  checksum — the hash must be strong with the full digest verified, or the swap
  is free.
- Don't store security-critical parameters as obvious immediates.
- Don't rely on anti-debug that only triggers when the whole program runs.
- Don't treat "signature valid" as "untampered" unless the checking code is
  itself integrity-protected.
- Don't assume asymmetric crypto helps if the public key lives unprotected in
  the client.

**The hierarchy of durability** (weakest → strongest), standing ranking:
anti-debug < signature self-check < license crypto < checksum guard network <
**features-not-present**.
«Place THIS target's layers on that scale; add/split tiers if it introduces a
class not yet on the ladder (e.g. server-side execution, VM-based obfuscation,
TPM/attestation).»

---

## 5. Analyst playbook — understanding an unknown scheme fast

«CARRY-FORWARD. The triage order that reaches the key insight soonest.»

1. **Check the version/edition string first.** `-demo`/`-trial` suffixes and
   tiny "feature" functions (prologue + `brk`) reveal an empty-vault design
   before you invest in the crypto.
2. **Diff function sizes against expectations.** A core routine that's suspiciously
   small is a stub — find the architectural boundary first.
3. **Map integrity checks before editing anything.**
4. **Identify crypto by structure**, not imports.
5. **Decide forge vs. substitute vs. collide** per secret.
6. **Drive functions directly** to escape whole-program anti-analysis.
7. «<target-specific triage shortcut discovered here>»

---

## 6. Appendix — artifact map

«Fill AS YOU WORK. These are the byproducts the knowledge base + LLM corpus +
triage tool consume — don't reconstruct at the end.»

- `patches/` — «named patch sets + rationale; keygen/collision generators;
  license generator; sample licenses; mock endpoints.»
- `out/` — «built variants (run-only, debuggable, substituted, contained…).»
- `tree/` — «the disassembly export the static analysis was driven from.»
- **Reversed functions** — «table: address → name → role. This is prime corpus.»
- **Q&A transcripts** — «the question→evidence→reasoning→conclusion records.»
- **Companion memory note** — «`<slug>.md`: exact addresses, masks, constants,
  verification transcripts.»

---

*End of document. Treat the specifics as illustrative of the patterns; the
patterns are the point.*
