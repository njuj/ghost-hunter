"""A PE32 image in a 64-bit process (an IL-only .NET assembly, as Windows maps them from the GAC): the loader does not
apply its x86 relocations there (S1c, measured on a local PowerShell dump). Synthetic images."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ghosthunter import pe as pelib  # noqa: E402
from ghosthunter.analyze import Context, analyze  # noqa: E402
from ghosthunter.model import Process  # noqa: E402
from pebuild import make_pe  # noqa: E402
from test_analyze import EXE, EXE_BASE, EXE_PE, Memory, image_regions, load, rules  # noqa: E402

GAC = r"C:\Windows\Microsoft.NET\assembly\GAC_MSIL\Sys.Numerics\v4.0_4.0.0.0__b77a5c561934e089\Sys.Numerics.dll"
PREF, BASE = 0x61F60000, 0x27C5D480000                # the measured case: preferred base, where it was mapped
STUB = 0x1100                                          # jmp [PREF+0x2000], the x86 entry stub, relocated by HIGHLOW
COR20 = struct.pack("<IHHII", 0x48, 2, 5, 0, 0) + struct.pack("<I", 1)    # cb, runtime 2.5, metadata, flags ILONLY
CODE = COR20.ljust(0x100, b"\x90") + b"\xff\x25" + struct.pack("<I", PREF + 0x2000) + b"\xcc" * 0x3a


def il_only(pe32: bytes, flags: int = 1) -> bytes:
    """The PE32 with data directory 14 at its COR20 header (RVA 0x1000) and that header's flags."""
    b = bytearray(pe32)
    struct.pack_into("<II", b, 0x80 + 24 + 96 + 14 * 8, 0x1000, 0x48)
    p = pelib.parse(bytes(b))
    struct.pack_into("<I", b, p.rva_to_off(0x1000) + 0x10, flags)
    return bytes(b)


def scan(pe32: bytes, edit=None, wow64=False, base=BASE):
    mem = Memory()
    exe = load(mem, EXE_BASE, EXE_PE)
    p = pelib.parse(pe32)
    mem.put(base, pe32[:p.size_of_headers])
    for s in p.sections:                               # what Windows maps: the file's bytes, not relocated
        mem.put(base + s.rva, p.data[s.raw_ptr:s.raw_ptr + s.raw_size].ljust(s.vsize, b"\0"), dirty=True)
    if edit:
        mem.write(base + edit[0], edit[1])
    regions = image_regions(EXE_BASE, EXE, exe) + image_regions(base, GAC, p)
    proc = Process(4242, "app.exe", EXE, regions, [], EXE_BASE, wow64, mem.read, mem.private_pages)
    files = {EXE.lower(): EXE_PE, GAC.lower(): pe32}
    return analyze(proc, Context(read_file=lambda f: files[f.lower()]))


class Pe32InA64BitProcess(unittest.TestCase):
    PE32 = il_only(make_pe(CODE, image_base=PREF, relocs=[STUB + 2], pe32=True))

    def test_its_unrelocated_bytes_are_what_the_file_holds(self):
        # phase 4: modified-code high, "2 bytes in 1 place" (the relocation applied with a 64-bit delta, cut to 32 bits)
        self.assertEqual(rules(scan(self.PE32)), [])

    def test_a_real_change_in_it_is_still_reported(self):
        self.assertEqual(rules(scan(self.PE32, (0x1030, b"\xcc\xcc\xcc\xcc"))), [("modified-code", "high")])
        # the relocation site itself, rewritten to a value that is neither the file's nor a relocated one
        self.assertEqual(rules(scan(self.PE32, (STUB + 2, b"\x41\x41\x41\x41"))), [("modified-code", "high")])

    def test_relocated_bytes_in_a_64_bit_process_are_a_change(self):
        # a value the loader never writes there: someone wrote it (or relocated it by hand)
        moved = struct.pack("<I", (PREF + 0x2000 + BASE - PREF) & 0xFFFFFFFF)
        self.assertEqual(rules(scan(self.PE32, (STUB + 2, moved))), [("modified-code", "high")])

    def test_in_a_32_bit_process_its_relocations_still_apply(self):
        base = 0x10000000
        moved = struct.pack("<I", PREF + 0x2000 + base - PREF)
        self.assertEqual(rules(scan(self.PE32, (STUB + 2, moved), wow64=True, base=base)), [])
        self.assertEqual(rules(scan(self.PE32, wow64=True, base=base)), [("modified-code", "high")])

    def test_a_native_pe32_keeps_its_relocations(self):
        # q5-qa review of 06: only what was measured (IL-only assemblies) is compared unrelocated; a native PE32 the
        # loader relocated stays compared relocated (a false positive at worst, never a hidden change)
        native = il_only(make_pe(CODE, image_base=PREF, relocs=[STUB + 2], pe32=True), flags=0)
        self.assertEqual(rules(scan(native)), [("modified-code", "high")])
        moved = struct.pack("<I", (PREF + 0x2000 + BASE - PREF) & 0xFFFFFFFF)
        self.assertEqual(rules(scan(native, (STUB + 2, moved))), [])

    def test_the_built_image_is_a_pe32_with_one_highlow_relocation(self):
        p = pelib.parse(self.PE32)
        self.assertFalse(p.is64)
        self.assertEqual((p.image_base, list(p.relocations())), (PREF, [(STUB + 2, 4)]))


if __name__ == "__main__":
    unittest.main()
