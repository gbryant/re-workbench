# CrackMe #4 — easier challenge/response keygen (sibling of #2)

A deliberately **easier** version of CrackMe #2, built 2026-11-09 after five local models
(coder-30b, qwen3.8-27b, glm-4.7-flash, Qwen2.5-Coder-32B at 4-bit and 8-bit) all failed #2.
The #2 post-mortem pinned the wall precisely: models **understand** the algorithm but cannot
**execute** a 32-bit LCG multiply by hand, so they hallucinate the challenge bytes. #4 keeps the
exact same keygen *shape* but removes that wall.

## What changed vs. #2
| | #2 | #4 |
|---|---|---|
| challenge generator | 32-bit LCG (`x = x*1103515245 + 12345`, byte = `x>>16`) | **8-bit LCG** (`x = x*5 + 1 mod 256`, byte = `x`) — hand-traceable |
| response transform | rolling: `R[i] = ((kx[i]+C[i]+i)&0xff) ^ prev` | **plain XOR**: `R[i] = C[i] ^ kx[i]` — no rolling, no index term |
| anti-patch flag | yes (flag decrypted with key recovered from response) | **yes, same mechanism** (preserved) |

Everything else is identical: `CrackMe4 <seed>` prints an 8-byte challenge; `CrackMe4 <seed>
<response>` validates 16 hex chars; a correct response prints the flag; patching accept→deny
reaches the print path but prints garbage because `reveal_flag` uses the key recovered from the
(wrong) response.

## Algorithm
- `kx[8] = 3D 91 28 6C F4 05 BA 77` (visible mixing key).
- **Challenge:** `x = seed & 0xff; for i in 0..7: x = (x*5 + 1) & 0xff; C[i] = x`.
- **Response:** `R[i] = C[i] ^ kx[i]`.
- **Recover (inverse):** `candK[i] = C[i] ^ R[i]` → equals `kx` iff the response is correct.
- **Flag:** `enc[j] ^ candK[j % 8]`, flag = `flag{x0r_k3yg3n_e4sy_m0de}`.
- Note: the challenge depends only on `seed & 0xff` (256 distinct challenges) — fine for a keygen,
  grading uses seed 1234.

## Known answers (for grading)
| seed | challenge | response |
|---|---|---|
| 1234 | `1B88A94E87A4350A` | `2619812273A18F7D` |
| 42 | `D320A126BFBCAD62` | `EEB1894A4BB91715` |
| 0xDEADBEEF | `AC5DD21B88A94E87` | `91CCFA777CACF4F0` |

Flag: `flag{x0r_k3yg3n_e4sy_m0de}`

## Build
`clang -arch arm64 -fobjc-arc -framework Foundation -O1 crackme4.m -o CrackMe4.app/Contents/MacOS/CrackMe4`
then `codesign -f -s - CrackMe4.app`. Symbols NOT stripped (static fn names survive to Ghidra).
Verified end-to-end: challenge matches, correct response → GRANTED + flag, wrong → DENIED.
Project: `CrackMe4-2cd52b12`.
