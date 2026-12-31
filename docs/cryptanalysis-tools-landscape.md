# Cryptanalysis & crypto-identification tooling — a reference map

A survey of the existing tool landscape for two tasks that keep coming up in CTFs,
crackmes, and binary cryptanalysis:

1. **Find** the crypto inside a binary — "where is the encryption, and what is it?"
2. **Break** the obfuscation on a blob of data — "I have ciphertext; recover the plaintext/key."

Think of this as the **binwalk analogy, applied to crypto**: just as binwalk carves
structure out of an opaque binary, these tools carve *cryptographic* structure out of
code and data. Keep this doc as a starting reference when planning how to attack a
challenge that needs this kind of analysis — pick the matching tool(s) before hand-rolling.

The unifying insight is at the bottom (["The common engine"](#the-common-engine)); read it
first if you only read one section — it explains *why* these tools work and where our own
tool's local-model runs tend to stumble.

---

## Half 1 — Find the crypto in the binary (static identification)

"binwalk, but for crypto." These run over a compiled binary (or its decompilation) and
tell you **where** the crypto is and, often, **what** algorithm it is — before you've
done any reversing by hand.

| Tool | What it does | When it helps |
|---|---|---|
| **binwalk** | Entropy graph + signature carving. High entropy = encrypted/compressed; low/structured = weak obfuscation or plain data. | First pass on any unknown blob. On a repeating-XOR blob it shows *structured* (not high) entropy → "this is weak XOR/obfuscation, not AES," steering you correctly. |
| **capa** (Mandiant) | Rule-based capability detection over disassembly. Ships rules like *"encrypt data using XOR," "hash with CRC32," "reference AES constants," "decode Base64."* | **The closest thing to auto-flagging a routine.** capa flags simple XOR loops as "encode/decrypt data using XOR" — pointing you straight at the function. |
| **FindCrypt family** — `findcrypt-yara`, Ghidra **findcrypt** plugin (TorgoTorgo), IDA **FindCrypt2**, **signsrch** (Auriemma), **Detect It Easy (DIE)**, **PEiD** | Scan for known crypto **constants**: AES S-boxes, SHA/MD5 initialization vectors, CRC/Base32/Base64 tables, RC/TEA round constants, etc. | Instantly identifies *standard* crypto. **Key limitation:** XOR has no constants, so these find **nothing** on a pure-XOR scheme — the key has to come from strings or data, not a constant DB. Great for AES/SHA/RSA, useless for rolling-XOR. |
| **YARA crypto rulesets** | Pattern-match crypto constants/signatures across files at scale. | Triage of many samples; confirming an algorithm family. |

**Rule of thumb:** run binwalk (entropy) + FindCrypt/DIE (constants) + capa (behavior) as a
cheap opening triage. If FindCrypt is silent but capa says "XOR" and binwalk shows
structured entropy → you're looking at a **custom/rolling-XOR** scheme, and you move to Half 2.

---

## Half 2 — Break the obfuscation on the data (automated cryptanalysis)

You have ciphertext (a resource, a firmware blob, a packed payload). These tools recover
the key and/or plaintext automatically — or get you most of the way.

| Tool | What it does | Notes / direct analog |
|---|---|---|
| **xortool** | Estimates XOR **key length** (counts equal bytes / Hamming distance across candidate periods) then recovers the key via per-column frequency analysis. | Automates autocorrelation-based key-length detection and per-column recovery on repeating-XOR blobs. `pip install xortool`. |
| **bbcrack / balbuzard** (Lagadec; ships on **REMnux**) | Brute-forces XOR/ROL/ADD/rotate transforms and **scores each candidate by how much plausible plaintext appears** (not an all-or-nothing test). | **Automates the exact rung our local model missed** — "pick the transform maximizing plaintext-ness" instead of a brittle 100%-printable predicate. bbcrack is the canonical "score-by-plaintext-fraction" tool. |
| **CyberChef** (GCHQ) | Browser-based transform pipeline. "XOR Brute Force" op + the **"Magic"** op, which auto-tries transforms and ranks by detected plaintext/entropy. | `From Hex → XOR Brute Force → Magic` is the GUI version of this whole exercise. Best for quick interactive exploration and sharing recipes. |
| **Ciphey → Ares** | Automated decryptors: run an A\*/heuristic search over many decoders, with a **plaintext detector** to know when they've won. | **Ares** (Rust) is the maintained successor; **Ciphey** is largely unmaintained. Strong on classical ciphers, encodings, and XOR-with-known-plaintext. |
| **XORSearch / XORStrings** (Didier Stevens) | Search a blob for a given string under all XOR/ROL/ROT keys (XORSearch) or surface strings that appear under brute transforms (XORStrings). | Great when you have a **crib** (a string you expect in the plaintext — e.g. a known header, a flag format, `http`). |
| **featherduster** (NCC Group) | Modular automated cryptanalysis framework — chains analysis + attack modules. | Heavier, scriptable; for when you're doing repeated structured attacks. |
| **RsaCtfTool** | Throws every known RSA attack (weak keys, common factors, Wiener, etc.) at a public key / ciphertext. | The RSA-specific analog of the above — CTF staple. |
| **angr / Z3** (symbolic execution / SMT) | Symbolically execute the decrypt routine, or solve "what input passes this check." | The algebraic end: lets you **run the decrypt routine on the blob without reimplementing it**, or solve for a key that satisfies constraints. Overkill for simple XOR, essential for custom keyed checks. |

**Rule of thumb:** if Half 1 says "custom XOR," reach for **xortool** (find the period/key)
and **bbcrack** or **CyberChef Magic** (brute + score). If you have a crib, **XORSearch**.
If it's a keyed *check* rather than a *transform*, **angr/Z3**. If it's RSA, **RsaCtfTool**.

---

## The common engine

Every automated cryptanalysis tool is really the same two pieces:

> **a transform search + a plaintext detector.**

The transform search is easy (try all shifts/keys/rotations). **The detector is the whole
game** — printable ratio, byte entropy, n-gram/language scoring, known-magic cribs. It's
what decides "this candidate is the answer."

This is *exactly* the pivot point in local-model cryptanalysis runs:

- **Brittle boolean detector (NEAR-MISS):** a model that writes a correct shift/key search
  over a repeating-XOR blob often fails at the last mile if its acceptance check requires 100%
  printable ASCII (`32≤b≤126 or b∈{10,13}`), rejecting valid plaintexts that contain a NUL
  separator or binary header.
- **Graded detector (PASS):** switching to *"score by FRACTION printable, take the max, don't
  require 100%, expect NUL/CRLF"* reliably recovers the correct shift/key.

**bbcrack, CyberChef Magic, and Ares all use smart, tolerant detectors by default.** That's
the single most important design idea to borrow: the detector should be *graded* (fraction /
score), never a boolean, and should tolerate structural bytes (NUL, CRLF, headers).

---

## Tie-back to our tool (`triage.py`)

These map onto the "deterministic pre-processing enrichment" theme (see
`ask-agent-model-support.md`, the naming pre-pass and constants-DB idea). Three borrowable,
deterministic passes — all with mature prior art to lift rather than reinvent — in
increasing leverage:

1. **Entropy pass** on any attached blob (`--data`) → classify "structured obfuscation vs.
   real crypto" instantly. Cheap; the binwalk move.
2. **FindCrypt/capa-style scan** over the decompiled functions → auto-label crypto routines.
   *This is* the constants/pattern DB idea from the naming pre-pass, and the rule sets
   (capa, findcrypt-yara) already exist to borrow.
3. **xortool/bbcrack-style blob analyzer** as a deterministic step or agent tool → hand the
   model *"likely XOR, period N, candidate keys, best-scoring shift"* instead of making it
   derive all that. **Highest leverage:** it slots directly into the existing `ask --data`
   plumbing. The key piece to get right is the **graded plaintext detector**
   (fraction/entropy/n-gram, tolerant of structural bytes) — the exact thing a local model
   often gets wrong unaided.

The through-line: most repeating-XOR and classical-obfuscation cryptanalysis *is* automatable,
and the field's prior art (xortool's key-length statistics, bbcrack's plaintext scoring, capa's
behavior rules) is mature enough to adopt wholesale.

---

## Quick reference — pick a tool

| Situation | Start with |
|---|---|
| Unknown blob, "is this even encrypted?" | binwalk (entropy), DIE |
| "Where's the crypto in this binary?" | capa, FindCrypt/findcrypt-yara, Ghidra findcrypt plugin |
| Standard algorithm suspected (AES/SHA/RSA/CRC) | FindCrypt family, signsrch |
| Pure/rolling XOR, unknown key | **xortool** (period+key) → **bbcrack** / CyberChef Magic (brute+score) |
| You know a string that's in the plaintext (crib) | XORSearch, XORStrings |
| Classical cipher / layered encoding | CyberChef Magic, **Ares** (not Ciphey — unmaintained) |
| Keyed *check* rather than a transform | **angr** / **Z3** (symbolic) |
| RSA | RsaCtfTool |
| General interactive exploration / sharing a recipe | CyberChef |

## Sources
- xortool — <https://pypi.org/project/xortool/>
- Ciphey — <https://github.com/Ciphey/Ciphey> · Ares (maintained successor) — <https://github.com/bee-san/Ares>
- CyberChef — <https://gchq.github.io/CyberChef/>
- capa — <https://github.com/mandiant/capa>
- REMnux deobfuscation tools (bbcrack/balbuzard) — <https://docs.remnux.org/discover-the-tools/examine+static+properties/deobfuscation>
- Automated XOR brute-force overview — <https://inventivehq.com/blog/xor-brute-force-cryptanalysis-automated>

*Companion docs: `bench-public-challenges.md` (the IOLI/Flare-On cross-arch ladder),
`eval-2026-11-08.md` (the local-model escalation ladder), and `eval-2026-12-19.md`.*
