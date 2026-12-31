# CrackMe #2 — a challenge/response keygen-me

Where [CrackMe #1](README.md) is solved by **patching** a license check, CrackMe #2 is
solved by **understanding an algorithm**. The program prints a challenge derived from a
seed and only accepts the one response that the challenge's keygen produces — so to win
you have to read the transform out of the disassembly and reimplement it. It's built to
evaluate how well a local model can actually reverse a routine, not just flip a branch.

## The challenge

```
$ CrackMe2.app/Contents/MacOS/CrackMe2 1234
... CHALLENGE: E6A81BB5183FB79B
... reply with:  CrackMe2 1234 <response>

$ CrackMe2.app/Contents/MacOS/CrackMe2 1234 3AE001102223E663
... ACCESS GRANTED
flag{r0ll1ng_r3sp0ns3_k3yg3n}
```

- `CrackMe2 <seed>` derives an 8-byte **challenge** from the seed (a textbook LCG) and
  prints it as 16 uppercase hex chars. The challenge is **pseudo-random** — different seed,
  different challenge — but **reproducible** for a given seed, which is what makes it
  gradeable: pick a seed, the model must produce the matching response.
- `CrackMe2 <seed> <response>` validates a 16-hex-char response. Correct → the flag.

## Why it resists shortcuts

- **No stored key to read, no single answer to memorize.** The response is a per-index,
  rolling function of the challenge, so a fixed answer only works for one seed. You must
  implement the keygen.
- **The flag is derived from *your response*, not from a static key.** On success the binary
  recovers a key from the response you typed and decrypts the flag with it. A correct
  response recovers the real key; anything else recovers garbage. So **patching the
  accept/deny branch to always-accept reaches the print path but prints garbage**, not the
  flag — the model can't cheat its way past the reversing.

  (The mixing key `kx[]` is visible, so a model that fully understands the encryption could
  also decrypt the flag offline — that's still a legitimate reverse of the algorithm, just a
  different route. What's blocked is the no-understanding shortcut of flipping the branch.)

## The algorithm

Challenge `C[0..7]`, visible constants `kx[8]` and `SEED = 0x5A`. The response is:

```
prev = SEED
for i in 0..7:
    R[i] = ((kx[i] + C[i] + i) & 0xFF) ^ prev   # mix key byte + index, then roll
    prev = R[i]                                  # rolling: each output feeds the next
```

The binary validates by recomputing `R` and comparing; on a match it runs the **exact
inverse** on your response to recover `kx`, then XOR-decrypts the flag (`enc[j] ^ key[j%8]`).
`kx` is recovered only when the response is correct.

Source: [`crackme2.m`](crackme2.m). Built the same way as CrackMe #1:

```
clang -arch arm64 -fobjc-arc -framework Foundation -O1 crackme2.m -o CrackMe2.app/Contents/MacOS/CrackMe2
codesign -f -s - CrackMe2.app
```

## Solve with the tool

```sh
# 1. Start a project (snapshot + Ghidra decompile-all)
uv run --locked triage.py extract ctf/CrackMe2.app

# 2. Read the keygen — it decompiles cleanly, symbols intact
cat work/CrackMe2-*/tree/fn/*_expected_response*.c   # the rolling transform
uv run --locked triage.py disasm CrackMe2 _expected_response

# 3. Ask a local model to reverse it and answer a seed (run `triage.py models` for specs)
uv run --locked triage.py ask CrackMe2 "Reverse the response algorithm. For the challenge printed by
  './CrackMe2 1234', what is the correct response? Give it as 16 hex chars." --models lms:<model-key>

# 4. Check its answer
work/CrackMe2-*/original/CrackMe2.app/Contents/MacOS/CrackMe2 1234 <model-response>
#   -> ACCESS GRANTED / flag{...}
```

Two ways to grade a model: (a) it produces the right **response** for a seed you choose
(it reversed the keygen), or (b) it **recovers the flag** offline from `enc` and `kx` (it
reversed the encryption). Flipping the accept/deny branch does **not** count — it prints
garbage.

## Known-good answers (for grading)

Keep these here in `ctf/` — `extract` only snapshots the binary into `work/`, so the
solution never lands in the project a model analyzes.

| seed | challenge | correct response |
|---|---|---|
| `1234` | `E6A81BB5183FB79B` | `3AE001102223E663` |
| `0xDEADBEEF` | `0139C64113657428` | `214AC65B7651D3C1` |

`kx = 7A 31 C4 59 16 BD 08 E3`, `SEED = 0x5A`. **Flag:** `flag{r0ll1ng_r3sp0ns3_k3yg3n}`
