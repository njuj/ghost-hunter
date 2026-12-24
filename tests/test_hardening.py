"""What a hostile process can do to the scanner: forge the DLL file behind one of its mappings (process
herpaderping leaves any content at the path of a mapped image), forge its threads' stack bounds, point
its import table into odd memory, and put escape sequences in names. Also the evidence each finding
carries and how the CLI reports what it could not examine.

Synthetic snapshots run on any OS. Live tests on Windows only read the test's own child processes."""

import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ghosthunter import pe as pelib  # noqa: E402
from ghosthunter.analyze import MAX_CALL_READS, MAX_STACKS, Context, analyze  # noqa: E402
from ghosthunter.cli import dump, render  # noqa: E402
from ghosthunter.model import MEM_IMAGE, MEM_PRIVATE, Process, Region, Thread  # noqa: E402
from pebuild import make_pe  # noqa: E402
from test_analyze import (DLL, DLL_BASE, EXE, EXE_BASE, EXE_PE, HEAP, RW, RWX, RX, Memory, image_regions, load,  # noqa: E402
                          make_process, rules)

DIRS, SECTIONS = 0x80 + 24 + 112, 0x80 + 24 + 240          # data directories and section table in pebuild's layout
TARGET = Path(__file__).resolve().parent / "target.py"




def trust(found):
    """How a JIT host's lowering came out: the severity, or for medium 'trusted' (a runtime-trusted process, floored
    at medium until the memory's shape is verified: q5-qa H1) or 'by name' (UNVERIFIED)."""
    f, = found
    if f.severity != "medium":
        return f.severity
    return "trusted" if "uncertain" in f.evidence else "by name"

def clr_header(mem, base: int, rva: int = 0x3800, size: int = 0x48, cb: int = 0x48, major: int = 2):
    """Data directory 14 of the image mapped at `base`, and an IMAGE_COR20_HEADER at `rva` (cb, runtime version)."""
    mem.write(base + DIRS + 14 * 8, struct.pack("<II", rva, size))
    if rva:                                          # rva 0: the directory points at the image's own headers
        mem.put(base + rva, struct.pack("<IHH", cb, major, 5).ljust(0x48, b"\0"))

class CountingMemory(Memory):
    def __init__(self):
        super().__init__()
        self.reads, self.read_bytes = [], 0

    def read(self, addr, size):
        self.reads.append(size)
        self.read_bytes += size
        return super().read(addr, size)


def forged(data: bytes, offset: int, fmt: str, *values) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, *values)
    return bytes(out)


def process_with(dll: bytes, mapped: bytes | None = None, mem=None, extra=(), path=DLL):
    """app.exe and a DLL whose file on disk is `dll` and whose memory holds `mapped` as the loader lays it out
    (default: the same file)."""
    mem = mem or Memory()
    exe = load(mem, EXE_BASE, EXE_PE)
    lib = load(mem, DLL_BASE, mapped or dll)
    regions = image_regions(EXE_BASE, EXE, exe) + image_regions(DLL_BASE, path, lib) + list(extra)
    proc = Process(4242, "app.exe", EXE, regions, [], EXE_BASE, False, mem.read, mem.private_pages)
    files = {EXE.lower(): EXE_PE, path.lower(): dll}
    return proc, mem, Context(read_file=lambda p: files[p.lower()])


def peak_mb(fn) -> float:
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1] / 2**20
    finally:
        tracemalloc.stop()


class ForgedFileOnDisk(unittest.TestCase):
    def test_damaged_dll_files_fail_only_as_the_caller_expects(self):
        # Context._parse turns PEError and struct.error into "no file"; anything else would end a process's scan
        good = make_pe(b"\x90" * 64 + b"\xc3", relocs=[0x1008, 0x1010], exports={"Run": 0x1000, "Go": 0x1010})
        rnd = random.Random(21)
        for _ in range(1500):
            data = bytearray(good[:rnd.randrange(len(good))] if rnd.random() < .2 else good)
            for _ in range(rnd.randrange(1, 20)):
                if data:
                    where = rnd.randrange(min(len(data), 0x400)) if rnd.random() < .6 else rnd.randrange(len(data))
                    data[where] = rnd.randrange(256)
            try:
                p = pelib.parse(bytes(data))
                p.exports(), p.iat_ranges(), list(p.relocations())
                for s in p.sections[:4]:
                    size = min(s.vsize or s.raw_size, 0x20000)
                    self.assertEqual(len(p.section_image(s, 0x7FF600000000, size)), size)
            except (pelib.PEError, struct.error):
                pass

    def test_forged_relocation_size_reads_no_more_than_the_file(self):
        dll = forged(make_pe(b"\x90" * 0x1000, relocs=[0x1010]), DIRS + 5 * 8 + 4, "<I", 64 << 20)
        self.assertLess(peak_mb(lambda: list(pelib.parse(dll).relocations())), 4)
        self.assertEqual(list(pelib.parse(dll).relocations()), [(0x1010, 8)])

    def test_forged_section_size_is_cut_to_the_mapped_module(self):
        dll = make_pe(b"\x90" * 0x1000)
        proc, mem, ctx = process_with(forged(dll, SECTIONS + 8, "<I", 64 << 20), mapped=dll)
        mem.write(DLL_BASE + 0x1030, b"\xcc" * 4)
        found = []
        self.assertLess(peak_mb(lambda: found.extend(analyze(proc, ctx))), 4)
        self.assertEqual(rules(found), [("modified-code", "high")])

    def test_delay_import_table_is_read_in_bounded_steps(self):
        body = bytearray(b"\x41" * 0x1000)
        for k in range(0, len(body), 32):
            struct.pack_into("<I", body, k + 16, 0x1000)          # each name table points at non-zero bytes
        pe = pelib.parse(forged(make_pe(bytes(body)), DIRS + 13 * 8, "<II", 0x1000, len(body)))
        calls = []
        mapped = pe.mapped
        pe.mapped = lambda rva, size: calls.append(size) or mapped(rva, size)
        self.assertEqual(len(pe.iat_ranges()), len(body) // 32)
        self.assertLess(len(calls), 1000)                         # was one call per name: 524,416

    def test_many_exports_and_many_changes_stay_fast(self):
        code = 0x10000
        proc, mem, ctx = process_with(make_pe(b"\x90" * code, exports={f"F{i}": 0x1000 + i for i in range(60000)}))
        for k in range(0, code, 9):
            mem.write(DLL_BASE + 0x1000 + k, b"\xcc")
        started = time.process_time()
        analyze(proc, ctx)
        self.assertLess(time.process_time() - started, 5)        # CPU seconds; was every export scanned per change: 21 s

    def test_only_headers_are_kept_for_files_whose_code_is_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "setup.exe")
            with open(path, "wb") as fh:
                fh.write(make_pe(b"\x90" * 0x1000))
                fh.truncate(16 << 20)                             # an installer's overlay
            ctx = Context()
            self.assertLessEqual(len(ctx.pe(path).data), 0x1000)
            self.assertEqual(len(ctx.image(path, 0x10000).data), 0x10000)


class ForgedProcessMemory(unittest.TestCase):
    def stacks(self, ranges, values=b"", extra=()):
        """Threads whose TEBs name the given (limit, top) stack ranges; the stacks hold `values`. HEAP is 64 KB
        of private RX memory with no call instruction in it."""
        mem = CountingMemory()
        threads = []
        for i, (limit, top) in enumerate(ranges):
            teb = 0x30000000 + i * 0x1000
            mem.put(teb, struct.pack("<QQQ", 0, top, limit))
            if limit not in mem.blocks:
                mem.put(limit, values.ljust(top - limit, b"\0"))
            threads.append(Thread(100 + i, DLL_BASE + 0x1000, teb))
        mem.put(HEAP, b"\x90" * 0x10000)
        extra = [Region(HEAP, 0x10000, HEAP, RX, RX, MEM_PRIVATE), *extra]
        proc, _, ctx = make_process(mem, extra=extra, threads=threads)
        return proc, mem, analyze(proc, ctx)

    def test_stack_reads_stop_at_the_process_budget(self):
        mb = 1 << 20
        proc, mem, _ = self.stacks([(0x100000000 + i * mb, 0x100000000 + (i + 1) * mb) for i in range(24)])
        self.assertLessEqual(mem.read_bytes, MAX_STACKS + mb)
        self.assertIn("8 threads not read", proc.limits[0])

    def test_tebs_naming_one_stack_read_it_once(self):
        proc, mem, _ = self.stacks([(0x100000000, 0x100100000)] * 50)
        self.assertLess(mem.read_bytes, 2 << 20)
        self.assertEqual(proc.limits, [])

    def test_checks_for_a_call_are_capped(self):
        values = struct.pack(f"<{MAX_CALL_READS + 500}Q", *(HEAP + 8 + 2 * i for i in range(MAX_CALL_READS + 500)))
        proc, mem, _ = self.stacks([(0x100000000, 0x100000000 + 0x10000)], values)
        self.assertLessEqual(mem.reads.count(7), MAX_CALL_READS)
        self.assertIn("500 stack values", proc.limits[0])

    def test_masked_code_is_found_after_the_cap(self):
        # decoys use up the call checks; a return into code made non-executable needs none
        decoys = [HEAP + 8 + 2 * i for i in range(MAX_CALL_READS + 10)]
        masked = HEAP + 0x20000 + 0x17
        values = struct.pack(f"<{len(decoys) + 1}Q", *decoys, masked)
        sleeping = Region(HEAP + 0x20000, 0x1000, HEAP + 0x20000, RWX, RW, MEM_PRIVATE)
        proc, _, found = self.stacks([(0x100000000, 0x100000000 + 0x10000)], values, [sleeping])
        self.assertIn(("stack-return", "critical", masked), [(f.rule, f.severity, f.address) for f in found])
        self.assertTrue(proc.limits)

    def test_import_slot_into_an_allocation_whose_first_page_is_not_committed(self):
        exe = forged(EXE_PE, DIRS + 12 * 8, "<II", 0x2000, 0x10)  # an import table over .rdata
        proc, mem, ctx = make_process(files={EXE.lower(): exe, DLL.lower(): make_pe(b"\x90")})
        code = HEAP + 0x1000                                      # the allocation starts at HEAP, reserved only
        mem.put(code, b"\xc3" * 0x1000)
        mem.write(EXE_BASE + 0x2000, code.to_bytes(8, "little"))
        proc.regions.append(Region(code, 0x1000, HEAP, RX, RX, MEM_PRIVATE))
        found = analyze(proc, ctx)
        self.assertEqual(rules(found), [("iat-hook", "critical")])
        self.assertIn("RX memory", found[0].detail)


class SecurityProductHooks(unittest.TestCase):
    def test_a_thread_inside_a_hooked_function_is_reported_with_the_hook(self):
        # a product's hook: jmp to a private stub that calls into the product's DLL (here the program itself);
        # a thread waiting inside the hooked function returns into that stub
        mem = Memory()
        stub_at = DLL_BASE - 0x100000
        stub = b"\xff\x25\x00\x00\x00\x00" + (EXE_BASE + 0x1000).to_bytes(8, "little") + b"\x90\x90\xff\xd0"
        mem.put(stub_at, stub.ljust(0x1000, b"\0"))
        mem.put(0x30000000, struct.pack("<QQQ", 0, 0x31002000, 0x31000000))
        mem.put(0x31000000, struct.pack("<Q", stub_at + len(stub)).ljust(0x2000, b"\0"))
        proc, mem, ctx = make_process(mem, extra=[Region(stub_at, 0x1000, stub_at, RX, RX, MEM_PRIVATE)],
                                      threads=[Thread(9, DLL_BASE + 0x1000, 0x30000000)])
        mem.write(DLL_BASE + 0x1000, b"\xe9" + struct.pack("<i", stub_at - (DLL_BASE + 0x1005)))
        self.assertEqual(rules(analyze(proc, ctx)), [("inline-hook", "low")])


SYS = r"C:\Windows\System32\ntdll.dll"
DOTNET = r"C:\Program Files\dotnet\dotnet.exe"
CLRJIT = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clrjit.dll"


class JitHosts(unittest.TestCase):
    def masked(self, value: int, name: str, path: str = DOTNET, modules=(SYS,), clr: bool = False, more=()):
        """A thread whose stack holds `value`, pointing into memory allocated RWX and now RW (.NET's heaps look
        like this, and so does a sleep-masked implant). `modules`: image paths mapped too (ntdll.dll's gives the
        system drive)."""
        mem = Memory()
        mem.put(0x30000000, struct.pack("<QQQ", 0, 0x31002000, 0x31000000))
        mem.put(0x31000000, struct.pack(f"<{1 + len(more)}Q", value, *more).ljust(0x2000, b"\0"))
        mem.put(HEAP, b"\0" * 0x1000)
        images = [Region(0x7FFB00000000 + i * 0x10000, 0x1000, 0x7FFB00000000 + i * 0x10000, 0x80, 0x02, MEM_IMAGE, m)
                  for i, m in enumerate(modules)]
        proc, _, _ = make_process(mem, extra=[Region(HEAP, 0x1000, HEAP, RWX, RW, MEM_PRIVATE)] + images,
                                  threads=[Thread(5, DLL_BASE + 0x1000, 0x30000000)], name=name, path=path)
        if clr:                                      # the program is a .NET assembly
            clr_header(mem, EXE_BASE, **(clr if isinstance(clr, dict) else {}))
        from test_analyze import DLL_PE
        known = {path.lower(): EXE_PE, DLL.lower(): DLL_PE}

        def read(p):
            if p.lower() in known:
                return known[p.lower()]
            raise FileNotFoundError(p)
        return [f for f in analyze(proc, Context(read_file=read)) if f.rule == "stack-return"]

    def test_aligned_pointers_into_a_jit_heap_are_not_sleeping_code(self):
        # q5-qa F1 (review of 08): in a runtime-trusted host the aligned skip hid a masked return entirely; it is
        # medium with `uncertain` now
        found = self.masked(HEAP + 0x40, "dotnet.exe")
        self.assertEqual(trust(found), "trusted")
        self.assertIn("8-byte aligned", found[0].evidence["aligned"])

    def test_an_aligned_masked_return_in_a_host_known_by_name_only_is_reported(self):
        # F1b: the skip stayed for a host known by name only, so a program next to a clrjit.dll hid it completely
        for name, path, modules in (("dotnet.exe", r"C:\Users\v\Downloads\dotnet.exe", (SYS,)),
                                    ("evil.exe", r"C:\Users\v\Downloads\evil.exe", (SYS, CLRJIT)),
                                    ("evil.exe", r"C:\Users\v\Downloads\evil.exe", (SYS, r"C:\Users\v\Downloads\clrjit.dll"))):
            with self.subTest(path=path, modules=modules):
                found = self.masked(HEAP + 0x40, name, path, modules)
                self.assertEqual(rules(found), [("stack-return", "medium")])
                self.assertIn("JIT host by name only; location not verified", found[0].evidence["lowered_by"])
                self.assertIn("8-byte aligned", found[0].evidence["aligned"])
        self.assertNotIn("aligned", self.masked(HEAP + 0x17, "dotnet.exe", r"C:\Users\v\Downloads\dotnet.exe")[0].evidence)

    def test_an_aligned_decoy_does_not_replace_the_unaligned_return_address(self):
        for stack in ((HEAP + 0x17, HEAP + 0x40), (HEAP + 0x40, HEAP + 0x17)):
            found = self.masked(stack[0], "dotnet.exe", r"C:\Users\v\Downloads\dotnet.exe", more=stack[1:])
            self.assertEqual([f.address for f in found], [HEAP + 0x17])
            self.assertNotIn("aligned", found[0].evidence)

    def test_a_return_address_in_a_jit_host_is_low_and_says_why(self):
        found = self.masked(HEAP + 0x17, "dotnet.exe")
        self.assertEqual(trust(found), "trusted")                    # low before q5-qa H1
        self.assertIn("JIT engine", found[0].evidence["lowered_by"])

    def test_a_jit_name_lowers_fully_only_at_its_install_location_on_the_system_drive(self):
        # e5-qa (phase 4, GH-1): the process name or a JIT DLL's base name alone lowered a stack return into
        # private memory from critical to low (masked) or info, so node.exe in Downloads or a clr.dll in %TEMP%
        # hid injected code. Now: at its install location on ntdll.dll's drive, as before; a name elsewhere, medium
        user = r"C:\Users\v\AppData\Local\Programs\Microsoft VS Code\Code.exe"
        rows = [("app.exe", r"C:\app\app.exe", (SYS,), "critical"),                       # no JIT: unchanged
                ("dotnet.exe", DOTNET, (SYS,), "trusted"),
                ("node.exe", r"C:\Program Files\nodejs\node.exe", (SYS,), "trusted"),
                ("node.exe", r"\\?\C:\Program Files\nodejs\node.exe", (SYS,), "trusted"),
                ("powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", (SYS,), "trusted"),
                ("powershell.exe", r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe", (SYS,), "trusted"),
                ("app.exe", r"C:\app\app.exe", (SYS, CLRJIT), "by name"),                     # q5 INFO-1: see below
                ("code.exe", user, (SYS,), "by name"),                                        # a per-user install
                ("node.exe", r"C:\Users\v\Downloads\node.exe", (SYS,), "by name"),
                ("powershell.exe", r"C:\Users\Public\powershell.exe", (SYS,), "by name"),
                ("app.exe", r"C:\app\app.exe", (SYS, r"C:\Users\v\AppData\Local\Temp\clr.dll"), "by name"),
                ("node.exe", r"D:\Program Files\nodejs\node.exe", (SYS,), "by name"),          # not the system drive
                ("node.exe", r"C:\Program Files\nodejs\node.exe", (), "by name"),              # no ntdll.dll
                ("node.exe", r"C:\Program Files\nodejs\node.exe", (r"D:\Windows\System32\ntdll.dll",), "by name"),
                ("node.exe", r"C:\Program Files\..\Users\v\node.exe", (SYS,), "by name"),
                ("app.exe", r"C:\app\app.exe", (SYS, CLRJIT, CLRJIT), "by name"),                # the path held twice
                ("app.exe", r"C:\app\app.exe", (SYS, r"D:\Windows\Microsoft.NET\Framework64\v4.0.30319\clrjit.dll"),
                 "by name"),
                ("app.exe", r"C:\app\app.exe", (SYS, r"C:\Windows\Temp\clrjit.dll"), "by name"),
                ("app.exe", r"C:\app\app.exe", (SYS, r"C:\Windows\System32\Tasks\x\clrjit.dll"), "by name")]
        for name, path, modules, severity in rows:
            with self.subTest(name=name, path=path, modules=modules):
                found = self.masked(HEAP + 0x17, name, path, modules)
                self.assertEqual(trust(found), severity)
        # q5-qa INFO-1 (phase 5): a genuine runtime DLL loaded by a program in a user folder lent it full trust; now
        # only a program that is itself a .NET assembly (or at an install location) gets it
        for path, clr, severity in ((r"C:\Users\v\Downloads\evil.exe", False, "by name"),
                                    (r"C:\Users\v\Downloads\evil.exe", True, "trusted"),
                                    (r"C:\Program Files\Some App\app.exe", False, "trusted"),
                                    # q5-qa review of 04 (M2): a data directory 14 that is not a COR20 header
                                    (r"C:\Users\v\Downloads\evil.exe", {"size": 1}, "by name"),
                                    (r"C:\Users\v\Downloads\evil.exe", {"rva": 0}, "by name")):
            with self.subTest(path=path, clr=clr):
                found = self.masked(HEAP + 0x17, "app.exe", path, (SYS, CLRJIT), clr)
                self.assertEqual(trust(found), severity)
                if severity == "by name":
                    self.assertIn("is not at an install location and has no CLR header", found[0].evidence["lowered_by"])
                if severity == "by name":
                    self.assertIn("JIT host by name only; location not verified", found[0].evidence["lowered_by"])
                    self.assertNotIn("JIT-compiled", found[0].title)

    def test_outside_a_jit_host_any_value_is_critical(self):
        self.assertEqual(rules(self.masked(HEAP + 0x40, "app.exe")), [("stack-return", "critical")])


    def test_v8_files_next_to_a_program_lower_fully_only_at_an_install_location(self):
        # e4-field's review of unit 03 (M1): a V8 file, even empty, put next to any program in a user folder gave
        # full JIT trust. Now the program's own path must pass the same install-location check as a JIT name
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "snapshot_blob.bin").write_bytes(b"")              # synthetic, empty
            found = self.masked(HEAP + 0x17, "app.exe", os.path.join(tmp, "app.exe"))
            self.assertEqual(rules(found), [("stack-return", "medium")])
            reason = found[0].evidence["lowered_by"]
            self.assertIn("V8 files next to the program (snapshot_blob.bin", reason)
            self.assertTrue(reason.endswith("JIT host by name only; location not verified"))
        app = r"C:\Program Files\Some App\app.exe"                       # cannot be written here: the lookup is mocked
        with mock.patch("ghosthunter.analyze.os.path.exists", lambda p: p.lower() == r"c:\program files\some app\icudtl.dat"):
            found = self.masked(HEAP + 0x17, "app.exe", app)
        if os.name != "nt":            # CI on Linux, macOS: a Windows path is not a local path there, nothing lowers
            self.assertEqual(trust(found), "critical")
            return
        self.assertEqual(trust(found), "trusted")
        self.assertIn("icudtl.dat is next to the program", found[0].evidence["lowered_by"])


class Evidence(unittest.TestCase):
    def test_every_finding_carries_evidence(self):
        mem = Memory()
        mem.put(HEAP, make_pe(b"\xc3"))
        proc, _, ctx = make_process(mem, extra=[Region(HEAP, 0x3000, HEAP, RX, RX, MEM_PRIVATE)],
                                    threads=[Thread(7, HEAP + 0x10)])
        found = analyze(proc, ctx)
        self.assertEqual(rules(found), [("pe-in-memory", "critical"), ("thread-start", "critical")])
        self.assertEqual(found[0].evidence["pe_header"], "MZ and PE signature")
        self.assertEqual(found[1].evidence["threads"], [7])
        self.assertEqual(found[1].evidence["allocation"], f"{HEAP:#x}")
        self.assertNotIn("lowered_by", found[1].evidence)
        json.dumps([f.to_dict() for f in found])

    def test_a_lowered_severity_says_why(self):
        mem = Memory()
        mem.put(HEAP, b"\x90" * 0x1000)
        rwx = [Region(HEAP, 0x1000, HEAP, RWX, RWX, MEM_PRIVATE)]
        node = r"C:\Program Files\nodejs\node.exe"
        ntdll = Region(0x7FFC00000000, 0x1000, 0x7FFC00000000, 0x80, 0x02, MEM_IMAGE, SYS)
        from test_analyze import DLL_PE
        by_name = analyze(*make_process(mem, extra=rwx + [ntdll], name="node.exe", path=node,
                                        files={node.lower(): EXE_PE, DLL.lower(): DLL_PE, SYS.lower(): DLL_PE})[::2])
        self.assertEqual(rules(by_name), [("unbacked-exec", "medium")])                   # info before q5-qa H1
        self.assertIn("memory shape not verified", by_name[0].evidence["uncertain"])
        self.assertIn(f"the process is {node} (nothing else", by_name[0].evidence["lowered_by"])
        clr = CLRJIT
        engine = Region(0x7FFB00000000, 0x1000, 0x7FFB00000000, 0x80, 0x02, MEM_IMAGE, clr)
        proc, mem, ctx = make_process(mem, extra=rwx + [engine, ntdll],
                                      files={EXE.lower(): EXE_PE, DLL.lower(): DLL_PE, clr.lower(): DLL_PE,
                                             SYS.lower(): DLL_PE})
        clr_header(mem, EXE_BASE)                                              # a .NET program
        self.assertIn("clrjit.dll is loaded", analyze(proc, ctx)[0].evidence["lowered_by"])


class Output(unittest.TestCase):
    def test_names_from_a_process_cannot_drive_the_terminal(self):
        path = "C:\\app\\evil" + chr(0x202E) + "lld.exe"
        dll = make_pe(b"\x90" * 64, exports={"Do\x1b[2J\nFAKE LINE": 0x1000})
        proc, mem, ctx = process_with(dll, path=path, extra=[Region(HEAP, 0x1000, HEAP, RX, RX, MEM_PRIVATE)])
        mem.put(HEAP, b"\xc3" * 0x1000)
        mem.write(DLL_BASE + 0x1000, b"\xff\x25\x00\x00\x00\x00" + HEAP.to_bytes(8, "little"))
        proc.name, proc.path = "x" + chr(0x202E) + "txt.exe", path
        out = render([(proc, analyze(proc, ctx))], 0, 0.0, "low", False)
        self.assertNotIn("\x1b", out)
        self.assertNotIn(chr(0x202E), out)
        self.assertFalse(any(line.startswith("FAKE LINE") for line in out.splitlines()))
        self.assertIn("Do\\x1b[2J\\x0aFAKE LINE", out)
        self.assertIn("\\u202e", out)

    def test_surrogates_unassigned_and_astral_format_characters_are_escaped(self):
        # e5-qa (phase 4): Cs and Cn were printed (a lone surrogate became "?" on a UTF-8 stream, hiding what it
        # was), and a tag character above U+FFFF was written as \\u plus five digits, which reads as two characters
        from ghosthunter.cli import clean
        import unicodedata
        self.assertEqual(clean("a\udc80b"), "a\\udc80b")
        self.assertEqual(clean("\U000e0041"), "\\U000e0041")
        self.assertEqual(clean("\U0010ffff"), "\\U0010ffff")
        for c in "\ufdd0\uffff" + "".join(c for c in "\u2065\u0378" if unicodedata.category(c) == "Cn"):
            self.assertNotIn(c, clean(f"a{c}b"))
        for c in "C:\\Program Files\\\u00e9\\\u4e2d.dll\ue000":     # letters and private use (Co) are printed
            self.assertEqual(clean(c), c, hex(ord(c)))

    def test_a_bug_is_an_escaped_traceback_and_exit_2_not_findings(self):
        # e1-terminal's L-G1: main() had no catch-all, so a bug ended in a raw traceback and exit 1 (= findings)
        from ghosthunter import cli
        import contextlib, io
        from unittest import mock
        err = io.StringIO()
        boom = RuntimeError("bad \x1b]0;T\x07 name \u202e\U000e0041 end")
        with mock.patch.object(cli, "build_parser", side_effect=boom), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main([]), 2)
        text = err.getvalue()
        self.assertIn("Traceback (most recent call last):", text)
        self.assertIn("RuntimeError: bad \\x1b]0;T\\x07 name \\u202e\\U000e0041 end", text)
        self.assertFalse(any(c in text for c in "\x1b\x07\u202e\U000e0041"))
        for stop in (KeyboardInterrupt(), SystemExit(3)):            # not bugs: not caught
            with mock.patch.object(cli, "build_parser", side_effect=stop), self.assertRaises(type(stop)):
                cli.main([])

    def test_a_usage_error_cannot_drive_the_terminal(self):
        # argparse repeats an unknown argument in its error; one starting with - is taken for an option
        from ghosthunter import cli
        import contextlib, io
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            cli.main(["-\x1b]0;T\x07x", "--name", "a", "\u202ebad"])
        self.assertEqual(stop.exception.code, 2)
        self.assertNotIn("\x1b", err.getvalue())
        self.assertNotIn("\u202e", err.getvalue())
        self.assertIn("-\\x1b]0;T\\x07x", err.getvalue())

    def test_a_limit_is_printed_for_a_process_without_findings(self):
        proc, _, ctx = make_process()
        proc.limits.append("stacks of 3 threads not read")
        out = render([(proc, analyze(proc, ctx))], 0, 0.0, "low", False)
        self.assertIn("incomplete: stacks of 3 threads not read", out)
        self.assertIn("1 process not examined in full", out)

    def test_dump_names_stay_in_the_folder(self):
        mem = Memory()
        mem.put(HEAP, make_pe(b"\xc3"))
        proc, _, ctx = make_process(mem, extra=[Region(HEAP, 0x3000, HEAP, RX, RX, MEM_PRIVATE)],
                                    threads=[Thread(7, HEAP + 0x10)], name="notes.txt:evil.exe")
        with tempfile.TemporaryDirectory() as d:
            written = dump(proc, analyze(proc, ctx), d)
            self.assertEqual(len(written), 1)                     # pe-in-memory and thread-start: one block, one file
            self.assertEqual(os.listdir(d), [os.path.basename(written[0]["file"])])
            self.assertTrue(os.listdir(d)[0].startswith("notes.txt_evil.exe_4242_"))

    def test_dump_never_overwrites_and_records_each_copy(self):
        mem = Memory()
        mem.put(HEAP, make_pe(b"\xc3"))
        proc, _, ctx = make_process(mem, extra=[Region(HEAP, 0x3000, HEAP, RX, RX, MEM_PRIVATE)],
                                    threads=[Thread(7, HEAP + 0x10)])
        found = analyze(proc, ctx)
        with tempfile.TemporaryDirectory() as d:
            first = dump(proc, found, d)
            path, data = first[0]["file"], Path(first[0]["file"]).read_bytes()
            self.assertEqual(first[0]["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual((first[0]["pid"], first[0]["start"], first[0]["size"]), (4242, f"{HEAP:#x}", len(data)))
            self.assertEqual(dump(proc, found, d), first)                 # the same bytes again: kept, still listed
            Path(path).write_bytes(b"an earlier, different copy")
            self.assertEqual(dump(proc, found, d), [])
            self.assertEqual(Path(path).read_bytes(), b"an earlier, different copy")
            self.assertTrue(any("not overwritten" in x for x in proc.limits), proc.limits)

    def test_no_invisible_or_bidi_characters_in_the_source(self):
        for path in list((ROOT / "ghosthunter").glob("*.py")) + list((ROOT / "tests").glob("*.py")):
            text = path.read_text(encoding="utf-8")
            bad = [c for c in text if ord(c) in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF) or 0x202A <= ord(c) <= 0x202E
                   or 0x2066 <= ord(c) <= 0x2069]
            self.assertEqual(bad, [], path.name)


@unittest.skipUnless(sys.platform == "win32", "live tests need Windows")
class LiveCli(unittest.TestCase):
    def spawn(self, mode="clean"):
        p = subprocess.Popen([sys.executable, str(TARGET), mode], stdout=subprocess.PIPE, text=True)

        def stop():
            p.kill()
            p.wait()
            p.stdout.close()
        self.addCleanup(stop)
        self.assertEqual(p.stdout.readline().split()[:1], ["ready"])
        return p

    def main_json(self, argv):
        import contextlib
        import io
        from ghosthunter import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(argv + ["--json"])
        return code, json.loads(out.getvalue())

    def test_one_failing_process_does_not_end_the_scan(self):
        from unittest import mock
        from ghosthunter import analyze as analysis
        a, b = self.spawn(), self.spawn("thread")
        real = analysis.analyze

        def fails_for_a(proc, ctx=None):
            if proc.pid == a.pid:
                raise struct.error("unpack requires a buffer of 8 bytes")
            return real(proc, ctx)
        with mock.patch.object(analysis, "analyze", fails_for_a):
            code, report = self.main_json(["--pid", str(a.pid), "--pid", str(b.pid)])
        procs = {p["pid"]: p for p in report["processes"]}
        self.assertEqual(code, 1)
        self.assertFalse(procs[a.pid]["complete"])
        self.assertIn("analysis stopped: error", procs[a.pid]["limits"][0])
        self.assertIn("thread-start", [f["rule"] for f in procs[b.pid]["findings"]])

    def test_a_process_that_exits_is_reported(self):
        from unittest import mock
        from ghosthunter import analyze as analysis
        from ghosthunter import collect
        live, dying = self.spawn(), self.spawn()
        listed = collect.list_processes()
        gone = max(pid for pid, _, _ in listed) + 400000              # listed, but gone before it is opened
        real = analysis.analyze

        def exits_while_scanned(proc, ctx=None):
            if proc.pid == dying.pid:
                dying.kill()
                dying.wait()
            return real(proc, ctx)
        with mock.patch.object(analysis, "analyze", exits_while_scanned), \
                mock.patch.object(collect, "list_processes", lambda: listed + [(gone, "gone.exe", 0)]):
            _, report = self.main_json(["--pid", str(live.pid), "--pid", str(gone), "--pid", str(dying.pid)])
        self.assertEqual(report["exited"], 1)
        procs = {p["pid"]: p for p in report["processes"]}
        self.assertTrue(procs[live.pid]["complete"])
        self.assertEqual(procs[dying.pid]["limits"], ["the process exited during the scan"])

    def test_json_keeps_every_earlier_key(self):
        p = self.spawn("thread")
        _, report = self.main_json(["--pid", str(p.pid)])
        self.assertLessEqual({"version", "skipped", "processes"}, set(report))
        self.assertLessEqual({"pid", "name", "path", "wow64", "findings"}, set(report["processes"][0]))
        self.assertLessEqual({"rule", "severity", "title", "detail", "address", "size", "preview", "technique"},
                             set(report["processes"][0]["findings"][0]))
        self.assertEqual(report["schema_version"], 2)

    def test_handles_are_closed(self):
        import ctypes
        from ctypes import wintypes as W
        from ghosthunter import collect
        from ghosthunter.analyze import analyze as run
        k32 = ctypes.WinDLL("kernel32")
        k32.GetCurrentProcess.restype = W.HANDLE
        k32.GetProcessHandleCount.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]

        def handles():
            n = W.DWORD()
            k32.GetProcessHandleCount(k32.GetCurrentProcess(), ctypes.byref(n))
            return n.value
        p = self.spawn("sleeper")
        proc, lp = collect.snapshot(p.pid)
        with lp:
            run(proc)
        before = handles()
        for _ in range(20):
            proc, lp = collect.snapshot(p.pid)
            with lp:
                run(proc)
        self.assertLessEqual(handles(), before + 2)


if __name__ == "__main__":
    unittest.main()
