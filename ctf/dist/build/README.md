# Exception-VM CrackMes (macOS · Apple Silicon)

Three original, self-contained reversing challenges for **macOS on Apple Silicon**. Each is a
tiny command-line program that prints a `flag{…}` only for the correct input. They are not
malware — just license-check puzzles.

The theme: the "check" is not ordinary code. It runs as a small **virtual machine whose
bytecode is a run of SVE instructions** — which are *undefined* on Apple Silicon, so each one
faults into a self-installed Mach exception handler that interprets it. In a disassembler the
logic looks like meaningless vector math; the real behavior lives in the exception handler.

## Requirements

- **Apple Silicon Mac (M-series), macOS 12+.** These will **not** run on Intel Macs or under
  Rosetta — the whole mechanism depends on SVE being absent on Apple Silicon.
- No dependencies. Each is a single ad-hoc-signed `.app` with a CLI binary inside.

## Running them

The binaries are ad-hoc signed, so macOS quarantines them on download. Clear the quarantine
flag once per app, then run the executable inside the bundle:

```sh
xattr -dr com.apple.quarantine CrackMe5.app
./CrackMe5.app/Contents/MacOS/CrackMe5 <args>
```

(If you still see "damaged" / Gatekeeper refusal, the `xattr` line above is what fixes it —
it's the quarantine attribute, not a signature problem.)

## The challenges

| # | Usage | Goal | Difficulty |
|---|-------|------|-----------|
| **5** | `CrackMe5 <nonce> <code>` | Find the 16-hex `code` valid for a given 32-bit `nonce`. A real keygen: the right input works for *any* nonce. | ★★★★☆ |
| **6** | `CrackMe6 <key:16hex>` | Recover the one 64-bit key. It is pinned by several scattered checks — you need all of them. | ★★★★★ |
| **7** | `CrackMe7 <key:16hex>` | Recover the one 64-bit key. **Beware:** a partial solution can print a flag that *looks* right but isn't. | ★★★★★ |

A correct input prints the flag. A wrong input prints garbage — there is no "ACCESS DENIED"
branch to patch, and the flag is derived from your input, so patching your way to the print
statement does not help. Intended solve = understand the VM and recover the input.

These are hardened against dynamic analysis; if runtime behavior surprises you, that is part
of the puzzle. Solving them statically is the intended path.

## Fair play

Please don't post full keys/keygens in public threads — write-ups with spoilers hidden are
welcome. Have fun.
