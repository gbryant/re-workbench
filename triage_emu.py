"""triage_emu - execute real functions from an extracted binary, as ground truth.

Maps the project's binary (per tree/layout.tsv, at its real VAs) into a Unicorn CPU
emulator, then lets you CALL an actual function from the target and read what it
produces. The point: to check a reversed transform you do not have to trust your
reimplementation - you run the REAL function and diff against it. The binary is the
oracle, so this works with no known-answer / no ground-truth file.

Typical use inside run_python:

    import triage_emu as emu
    e = emu.load()                               # maps this project's binary
    buf = e.alloc(b"\\x01\\x02\\x03\\x04")         # put bytes in emulator memory
    out = e.alloc(16)                            # output buffer
    e.call(0x14030aa00, [buf, 4])               # run the REAL function (args per ABI)
    print(e.read(out, 16).hex())

    # differential check: diff your reimplementation against the real function
    e.diff(real_fn=lambda b: run_real(e, b),
           mine_fn=my_python_version,
           gen_inputs=lambda i: bytes([i])*((i%64)+1), n=128, label="decrypt")
    # -> prints:  EMU-VERIFY label=decrypt inputs=128 match=128 verdict=PASS

ABI note: arguments map to REGISTERS by the platform convention, NOT to the
decompiler's param numbers (Ghidra often mis-numbers them). For a PE/x86-64 target
call(addr,[a,b,c,d]) -> RCX,RDX,R8,R9; extra args go on the stack. Returns the
return register (RAX / X0). When a function's arguments were erased by the
decompiler, recover them from the DISASSEMBLY of the call site, then supply them here.
"""
import json
import struct
from pathlib import Path

from unicorn import *
from unicorn.x86_const import *
try:
    from unicorn.arm64_const import *
    _HAVE_ARM64 = True
except Exception:
    _HAVE_ARM64 = False
try:
    from unicorn.arm_const import *
    _HAVE_ARM = True
except Exception:
    _HAVE_ARM = False

PAGE = 0x1000
def _adown(x): return x & ~(PAGE - 1)
def _aup(x):   return (x + PAGE - 1) & ~(PAGE - 1)

# scratch regions placed well away from any plausible image
STACK_BASE, STACK_SIZE = 0x7000_0000, 0x0020_0000
SCRATCH_BASE, SCRATCH_SIZE = 0x6000_0000, 0x0800_0000   # 128 MB arena for buffers
RET_SENTINEL = 0x5000_0000


class Convention:
    """Maps positional args -> registers + stack for one (arch, format)."""
    def __init__(self, name, int_regs, ret_reg, sp_reg, pc_reg,
                 shadow=0, stack_arg0=8, lr_reg=None):
        self.name = name
        self.int_regs = int_regs        # unicorn reg consts, in arg order
        self.ret_reg = ret_reg
        self.sp_reg = sp_reg
        self.pc_reg = pc_reg
        self.shadow = shadow            # bytes of shadow/home space (MS x64 = 0x20)
        self.stack_arg0 = stack_arg0    # offset from callee-entry SP to first stack arg
        self.lr_reg = lr_reg            # set => link-register ABI (no pushed return addr)


def _convention(arch, fmt):
    arch = (arch or "").lower(); fmt = (fmt or "").lower()
    if arch in ("x86_64", "x86-64", "amd64"):
        if fmt == "pe":   # Microsoft x64
            return Convention("ms-x64",
                              [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9],
                              UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP,
                              shadow=0x20, stack_arg0=0x28)
        return Convention("sysv-amd64",   # ELF / Mach-O
                          [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                           UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9],
                          UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP,
                          shadow=0, stack_arg0=0x8)
    if arch in ("aarch64", "arm64") and _HAVE_ARM64:
        return Convention("aapcs64",
                          [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                           UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7],
                          UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_PC,
                          shadow=0, stack_arg0=0x0, lr_reg=UC_ARM64_REG_LR)
    if arch == "arm" and _HAVE_ARM:                         # AArch32, AAPCS: r0-r3, ret r0, LR ABI
        return Convention("aapcs32",
                          [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3],
                          UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_PC,
                          shadow=0, stack_arg0=0x0, lr_reg=UC_ARM_REG_LR)
    raise EmuError(f"no calling convention for arch={arch!r} format={fmt!r}")


class EmuError(Exception):
    pass


def _find_project(project_dir):
    """Resolve the project dir: explicit arg, else staged 'emu_project.txt', else cwd."""
    if project_dir:
        return Path(project_dir)
    p = Path("emu_project.txt")
    if p.exists():
        return Path(p.read_text().strip())
    import os
    return Path(os.environ.get("EMU_PROJECT", "."))


def load(project_dir=None):
    """Build an Emu for a project and map its image. See module docstring."""
    return Emu(_find_project(project_dir)).map_image()


class Emu:
    def __init__(self, project_dir):
        self.pd = Path(project_dir)
        self.proj = json.loads((self.pd / "project.json").read_text())
        self.arch = self.proj.get("arch", "x86_64")
        self.fmt = self.proj.get("format", "")
        self.conv = _convention(self.arch, self.fmt)
        meta_p = self.pd / "tree" / "meta.json"
        self.image_base = 0
        if meta_p.exists():
            ib = json.loads(meta_p.read_text()).get("image_base")
            if ib:
                self.image_base = int(str(ib), 16)
        self.binary = self.pd / self.proj.get("target", "original")
        self.filebytes = self.binary.read_bytes()
        self.layout = self._layout()
        self.uc = None
        self._scratch = SCRATCH_BASE
        self.is64 = self.arch.lower() in ("x86_64", "x86-64", "amd64", "aarch64", "arm64")

    def _layout(self):
        rows = []
        for ln in (self.pd / "tree" / "layout.tsv").read_text().splitlines():
            f = ln.split("\t")
            if len(f) >= 4 and f[0] != "name":
                try:
                    rows.append(dict(name=f[0], start=int(f[1], 16),
                                     size=int(f[2]), fo=int(f[3])))
                except ValueError:
                    pass
        return rows

    # ---- memory ---------------------------------------------------------
    def map_image(self):
        if self.arch.lower() in ("x86_64", "x86-64", "amd64"):
            uc = Uc(UC_ARCH_X86, UC_MODE_64)
        elif self.arch.lower() in ("aarch64", "arm64"):
            uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        elif self.arch.lower() == "arm":                    # 32-bit AArch32, ARM mode
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        else:
            raise EmuError(f"unsupported arch {self.arch!r}")
        # Map the page-aligned UNION of all layout ranges, merging overlaps so mem_map
        # never double-maps a page. Sections routinely share a page (a Mach-O's header,
        # __text, __cstring and __const all land in the first page), so mapping must be
        # decoupled from filling.
        ranges = sorted((_adown(b["start"]), _aup(b["start"] + max(b["size"], 1)))
                        for b in self.layout)
        merged = []
        for s, e in ranges:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        for s, e in merged:
            uc.mem_map(s, e - s)
        # Fill EVERY file-backed section at its real VA, in a separate pass. A section
        # that shares a page with an earlier one still gets its bytes written -- the old
        # code skipped the whole entry on page overlap, which zeroed .text and __const
        # (so emu.call faulted UC_ERR_INSN_INVALID and key constants read back as zero).
        for b in sorted(self.layout, key=lambda r: r["start"]):
            if b["fo"] >= 0 and b["size"] > 0:              # file-backed: fill bytes
                uc.mem_write(b["start"], self.filebytes[b["fo"]: b["fo"] + b["size"]])
        uc.mem_map(STACK_BASE, STACK_SIZE)
        uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        uc.mem_map(RET_SENTINEL, PAGE)
        self.uc = uc
        return self

    def alloc(self, data_or_size, zero=True):
        """Reserve scratch memory; returns its address. bytes -> written; int -> size."""
        if isinstance(data_or_size, (bytes, bytearray)):
            n = len(data_or_size)
        else:
            n = int(data_or_size)
        addr = self._scratch
        step = _aup(max(n, 1)) + PAGE          # page gap between allocations
        if addr + step > SCRATCH_BASE + SCRATCH_SIZE:
            raise EmuError("scratch arena exhausted; call reset_scratch() between iterations")
        self._scratch = addr + step
        if zero and n:
            self.uc.mem_write(addr, b"\x00" * n)
        if isinstance(data_or_size, (bytes, bytearray)) and n:
            self.uc.mem_write(addr, bytes(data_or_size))
        return addr

    def reset_scratch(self):
        """Rewind the scratch allocator (reuse memory across diff iterations)."""
        self._scratch = SCRATCH_BASE

    def read(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))

    def write(self, addr, data):
        self.uc.mem_write(addr, bytes(data))

    def search(self, needle, limit=16):
        """Find a byte pattern anywhere in the mapped image; returns a list of VIRTUAL ADDRESSES.
        Use it to locate an embedded container/PE by its magic without knowing where it is, e.g.
        e.search(b"PEPSI64!") or e.search(b"MZ"). Scans file-backed sections (per layout.tsv)."""
        if isinstance(needle, str):
            needle = needle.encode()
        hits = []
        for b in sorted(self.layout, key=lambda r: r["start"]):
            if b["fo"] < 0:
                continue
            data = self.filebytes[b["fo"]: b["fo"] + b["size"]]
            i = data.find(needle)
            while i >= 0:
                hits.append(b["start"] + i)      # file offset -> virtual address
                if len(hits) >= limit:
                    return hits
                i = data.find(needle, i + 1)
        return hits

    # ---- calling --------------------------------------------------------
    def _mask(self, v):
        return v & 0xFFFFFFFFFFFFFFFF

    def call(self, addr, args=(), timeout_s=120, max_insns=0):
        """Run the real function at `addr`. Positional args -> registers then stack by
        this target's ABI (self.conv.name). Returns the return register (RAX / X0).
        Each arg is an int: a value, or a pointer you got from alloc()."""
        uc, conv = self.uc, self.conv
        args = [self._mask(a) for a in args]
        nreg = len(conv.int_regs)
        for i, a in enumerate(args[:nreg]):
            uc.reg_write(conv.int_regs[i], a)
        stack = args[nreg:]
        # frame: return slot + shadow + stack args, 16-aligned
        need = conv.stack_arg0 + len(stack) * 8
        sp = STACK_BASE + STACK_SIZE - PAGE - (_aup(need) + 0x40)
        sp &= ~0xF
        if conv.lr_reg is None:                 # x86: push return address, align so rsp%16==8
            sp += 8
            uc.mem_write(sp, struct.pack("<Q", RET_SENTINEL))
            for k, a in enumerate(stack):
                uc.mem_write(sp + conv.stack_arg0 + k * 8, struct.pack("<Q", a))
        else:                                   # aarch64: LR = return, args at [sp+0]
            uc.reg_write(conv.lr_reg, RET_SENTINEL)
            for k, a in enumerate(stack):
                uc.mem_write(sp + k * 8, struct.pack("<Q", a))
        uc.reg_write(conv.sp_reg, sp)
        uc.reg_write(conv.pc_reg, addr)
        uc.emu_start(addr, RET_SENTINEL, timeout=timeout_s * 1_000_000, count=max_insns)
        return uc.reg_read(conv.ret_reg)

    # ---- escape hatch ---------------------------------------------------
    _X86_NAMES = None

    def _reg_const(self, name):
        if Emu._X86_NAMES is None:
            import unicorn.x86_const as X
            Emu._X86_NAMES = {n[len("UC_X86_REG_"):].lower(): getattr(X, n)
                              for n in dir(X) if n.startswith("UC_X86_REG_")}
        key = name.lower()
        if key in Emu._X86_NAMES:
            return Emu._X86_NAMES[key]
        raise EmuError(f"unknown register {name!r}")

    def run(self, start, stop=None, regs=None, timeout_s=120, max_insns=0, reads=None):
        """Low-level: set registers (by name, e.g. {'rcx':..,'rsp':..}), run start->stop,
        then return {name: value} register reads plus any `reads`={name:(addr,n)} memory.
        Full control for functions whose ABI doesn't fit call()."""
        uc = self.uc
        regs = regs or {}
        for name, val in regs.items():
            uc.reg_write(self._reg_const(name), self._mask(int(val)))
        auto_ret = stop is None
        if stop is None:
            stop = RET_SENTINEL
        # convenience: if running to the default sentinel and a stack pointer was given,
        # seat the return address so the function's own `ret` lands on the sentinel.
        if auto_ret and self.conv.lr_reg is None:
            sp_name = next((n for n in regs if n.lower() in ("rsp", "esp", "sp")), None)
            if sp_name is not None:
                uc.mem_write(self._mask(int(regs[sp_name])), struct.pack("<Q", RET_SENTINEL))
        elif auto_ret and self.conv.lr_reg is not None:
            uc.reg_write(self.conv.lr_reg, RET_SENTINEL)
        uc.emu_start(start, stop, timeout=timeout_s * 1_000_000, count=max_insns)
        out = {}
        for name in (regs or {}):
            out[name] = uc.reg_read(self._reg_const(name))
        for name, (a, n) in (reads or {}).items():
            out[name] = self.read(a, n)
        return out

    # ---- differential verification -------------------------------------
    def diff(self, real_fn, mine_fn, gen_inputs, n=256, label="fn", show=3):
        """Run real_fn (uses this emulator -> ground truth) and mine_fn (your
        reimplementation) on n generated inputs and compare. Emits a machine-readable
        verdict line and returns True iff every input matched.

        real_fn(inp)->bytes|int, mine_fn(inp)->bytes|int, gen_inputs(i)->inp.
        """
        match = 0
        shown = 0
        for i in range(n):
            inp = gen_inputs(i)
            self.reset_scratch()
            try:
                r = real_fn(inp)
            except UcError as e:
                if shown < show:
                    print(f"  [diff] i={i} REAL faulted: {e}"); shown += 1
                continue
            m = mine_fn(inp)
            if isinstance(r, int) and isinstance(m, int):
                ok = (r & 0xFFFFFFFFFFFFFFFF) == (m & 0xFFFFFFFFFFFFFFFF)
            else:
                ok = bytes(r) == bytes(m)
            if ok:
                match += 1
            elif shown < show:
                def _p(x): return x if isinstance(x, int) else bytes(x)[:32].hex()
                print(f"  [diff] i={i} MISMATCH real={_p(r)} mine={_p(m)}")
                shown += 1
        verdict = "PASS" if match == n else "FAIL"
        print(f"EMU-VERIFY label={label} inputs={n} match={match} verdict={verdict}")
        return match == n


# -------- availability probe (used by triage.py to gate advertisement) ----
def can_emulate(project_dir):
    try:
        import importlib.util
        if importlib.util.find_spec("unicorn") is None:
            return False
        pd = Path(project_dir)
        proj = json.loads((pd / "project.json").read_text())
        if (proj.get("arch") or "").lower() not in ("x86_64", "x86-64", "amd64", "aarch64", "arm64"):
            return False
        return (pd / "tree" / "layout.tsv").exists()
    except Exception:
        return False


if __name__ == "__main__":
    import sys, zlib
    e = load(sys.argv[1] if len(sys.argv) > 1 else None)
    print(f"arch={e.arch} fmt={e.fmt} conv={e.conv.name} image_base=0x{e.image_base:x} "
          f"sections={len(e.layout)} binary={e.binary.name}")

    # PROOF 1: crc32 leaf (buf=RCX,len=RDX) vs zlib
    CRC32 = 0x14030aa00
    for t in [b"hello world", b"", bytes(range(256)), b"PEPSI64!" * 100]:
        buf = e.alloc(t if t else 16)
        got = e.call(CRC32, [buf, len(t)]) & 0xFFFFFFFF
        exp = zlib.crc32(t) & 0xFFFFFFFF
        print(f"  crc32 len={len(t):4} emu=0x{got:08x} zlib=0x{exp:08x} "
              f"{'OK' if got == exp else 'MISMATCH'}")

    # PROOF 2: real decrypt vs the binary's own gate CRC (header +0x4c)
    H = e.read(e.image_base + 0x30e000, 0x50)   # PEPSI64 header (VA 0x14030e000)
    g = lambda o: struct.unpack_from("<I", H, o)[0]
    comp, in_rva, tb_rva, cnt, key, crc_exp = g(0x14), g(0x2c), g(0x48), g(0x44), g(0x40), g(0x4c)
    out = e.alloc(comp + cnt + 0x1000)
    ret = e.call(0x14030af60, [e.image_base + in_rva, comp, e.image_base + tb_rva,
                               cnt, key, out, out + comp])
    crc = zlib.crc32(e.read(out, comp)) & 0xFFFFFFFF
    print(f"  decrypt ret={ret} crc=0x{crc:08x} gate=0x{crc_exp:08x} "
          f"{'*** PASS ***' if crc == crc_exp else 'MISMATCH'}")
