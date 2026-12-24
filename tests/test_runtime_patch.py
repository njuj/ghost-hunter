"""F3b: which changes in a genuine clr.dll or coreclr.dll are the runtime's own, and which are a patch. Every image here
is synthetic and labelled so: a small PE laid out like the parts of clr.dll that the runtime rewrites (the byte patterns
were read from clr.dll 4.8 and coreclr.dll 8 on disk and in processes the author started). Nothing is patched for real;
the changes are bytes in a made-up snapshot. Runs on any OS."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ghosthunter.analyze import Context, analyze  # noqa: E402
from ghosthunter.model import MEM_PRIVATE, Process, Region  # noqa: E402
from pebuild import make_pe  # noqa: E402
from test_analyze import DLL_CODE, EXE, EXE_BASE, EXE_PE, Memory, image_regions, load, rules  # noqa: E402

FW = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll"
FW32 = r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\clr.dll"
CORE = r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.11\coreclr.dll"
JVM = r"C:\Program Files\Java\jre\bin\server\jvm.dll"
NT, NT32, NT_BASE = r"C:\Windows\System32\ntdll.dll", r"C:\Windows\SysWOW64\ntdll.dll", 0x70000000
BASE = 0x60000000

FN, EXPORT, BARRIER, SHORT, LONG, PADDED, GETTER, ZERO, INLINE = 0x40, 0x80, 0x100, 0x200, 0x300, 0x380, 0x400, 0x440, 0x500   # offsets
WORD, STUB32, TEMPLATE32 = 0x608, 0x620, 0x700
PLAIN = bytes.fromhex("48895c2408574883ec20488bfa488bd9e8000000004885c0")          # an ordinary function's start


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace("F0", "f0" * 8).replace("f4", "f0" * 4))


SHORT_CODE = h("4889110f1f0048b8F0483bd0722b9048b8F048c1e90b803c01ff7502f3c3c60401ffc3")
LONG_CODE = h("4889110f1f0048b8F0483bd0723b9049b8F0493bd0732b9048b8F048c1e90b803c01ff7502f3c3c60401ffc3")
PADDED_CODE = h("4889110f1f0048b8F0c60401ffc36666660f1f840000000000f3c3")      # ends in padding and `rep ret`, as real ones do
CODE32 = h("890a81f9f4720dc1ea0a9080baf4ff7503c39090c682f4ffc3")


def section(x86: bool) -> bytes:
    b = bytearray(b"\xcc" * 0x800)

    def put(at, data):
        b[at:at + len(data)] = data
    put(FN, PLAIN)
    put(EXPORT, PLAIN)
    if x86:
        put(GETTER, b"\xeb\x3e")
        put(ZERO, b"\x33\xc0\xc3")
        put(WORD - 3, b"\xc3\x90\x90\0\0\0\0\x90\x90\x90\x90\x3b\x0d")
        put(TEMPLATE32, CODE32)
    else:
        put(BARRIER, h("488911488bc149b8F048c1e80c669049b9F04903c08038007506c600ff0f1f00493bd1723d0f1f0049b8F0493bd0732b90"
                       "48b8F048c1e90b803c01ff7502f3c3c60401ffc3"))
        put(SHORT, SHORT_CODE)
        put(LONG, LONG_CODE)
        put(PADDED, PADDED_CODE + PATCHES["xor eax, eax; ret"])            # and another function right after it
        put(GETTER, b"\xeb\x3e")
        put(ZERO, b"\x48\x33\xc0\xc3")
        put(INLINE, bytes.fromhex("654c8b1c25801400004d8b5370"))
    return bytes(b)


def filled(template: bytes, width: int = 8) -> bytes:
    """a barrier as the runtime writes it: heap addresses in its address fields"""
    out = template
    for i in range(8):
        out = out.replace(b"\xf0" * width, (0x1C0C3CC0D813 + i * 0x1000).to_bytes(8, "little")[:width], 1)
    return out


def reg32(template: bytes, reg: int) -> bytes:
    out = bytearray(filled(template, 4))
    out[1], out[3] = reg << 3 | 2, 0xF8 | reg
    return bytes(out)


def scan(changes, path=FW, x86=False, extra=()):
    """changes: [(offset in .text, bytes)] written into a mapped, otherwise unchanged, synthetic runtime DLL"""
    mem = Memory()
    dll = make_pe(section(x86), exports={"GetRuntime": 0x1000 + EXPORT}, pe32=x86, image_base=BASE)
    nt_path, nt = NT32 if x86 else NT, make_pe(DLL_CODE, relocs=[0x1010])
    regions = (image_regions(EXE_BASE, EXE, load(mem, EXE_BASE, EXE_PE)) + image_regions(BASE, path, load(mem, BASE, dll))
               + image_regions(NT_BASE, nt_path, load(mem, NT_BASE, nt)) + list(extra))
    for r in extra:
        mem.put(r.base, b"\x90" * r.size)
    for at, data in changes:
        mem.write(BASE + 0x1000 + at, data)
    files = {EXE.lower(): EXE_PE, path.lower(): dll, nt_path.lower(): nt}
    proc = Process(4242, "app.exe", EXE, regions, [], EXE_BASE, x86, mem.read, mem.private_pages)
    return analyze(proc, Context(read_file=lambda p: files[p.lower()]))


INFO = [("modified-code", "info")]
PATCHES = {"int3": b"\xcc", "ret": b"\xc3", "xor eax, eax; ret": b"\x31\xc0\xc3", "xor rax, rax; ret": b"\x48\x31\xc0\xc3",
           "mov eax, 0x80070057; ret": b"\xb8\x57\x00\x07\x80\xc3", "nop; ret": b"\x90\x90\xc3",
           "ret 0x18": b"\xc2\x18\x00", "push 0; pop rax; ret": b"\x6a\x00\x58\xc3"}
SLOT = struct.pack("<I", 0x14B0)
GETTER64, GETTER32 = b"\x65\x48\x8b\x04\x25" + SLOT + b"\xc3", b"\x64\xa1" + struct.pack("<I", 0xE2C) + b"\xc3"


class TheRuntimesOwnChanges(unittest.TestCase):
    def test_each_measured_kind_is_info(self):
        longer = filled(LONG_CODE)
        cases = {"barrier": (BARRIER, filled(SHORT_CODE)), "longer barrier": (BARRIER, longer),
                 "shorter over longer": (BARRIER, filled(SHORT_CODE) + longer[len(SHORT_CODE):]),
                 "getter": (GETTER, GETTER64), "inline slot": (INLINE + 5, SLOT)}
        for path in (FW, CORE):
            for what, change in cases.items():
                with self.subTest(what=what, path=path):
                    self.assertEqual(rules(scan([change], path)), INFO)
            self.assertEqual(rules(scan(list(cases.values()), path)), INFO)

    def test_each_measured_x86_kind_is_info(self):
        cases = [(STUB32, reg32(CODE32, 0)), (STUB32 + 0x30, reg32(CODE32, 5)), (GETTER, GETTER32), (WORD, b"\x19\x0a\xc7\x01")]
        for change in cases:
            with self.subTest(change=change[0]):
                self.assertEqual(rules(scan([change], FW32, True)), INFO)
        self.assertEqual(rules(scan(cases, FW32, True)), INFO)


class PatchesInAGenuineRuntime(unittest.TestCase):
    def test_disabling_patches_are_high_at_an_export_and_at_any_other_function(self):
        for path, x86 in ((FW, False), (CORE, False), (FW32, True)):
            for what, patch in PATCHES.items():
                for at, rule in ((EXPORT, "inline-hook"), (FN, "modified-code"), (FN + 5, "modified-code")):
                    with self.subTest(what=what, path=path, at=at):
                        self.assertEqual(rules(scan([(at, patch)], path, x86)), [(rule, "high")])

    def test_a_patch_beside_the_runtimes_own_changes_is_reported_next_to_them(self):
        found = scan([(BARRIER, filled(SHORT_CODE)), (GETTER, GETTER64), (FN, b"\xc3")])
        self.assertEqual(rules(found), [("modified-code", "high"), ("modified-code", "info")])
        self.assertEqual((found[0].address, found[0].evidence["bytes"]), (BASE + 0x1000 + FN, 1))
        self.assertIn("not one of the changes this runtime is known to make", found[0].evidence["not_lowered"])

    def test_a_patch_dressed_as_the_runtimes_own_change_is_high(self):
        barrier = filled(SHORT_CODE)
        cases = {"barrier that returns at once": (BARRIER, b"\xc3"),
                 "barrier with a return inside": (BARRIER, barrier[:3] + b"\xc3" + barrier[4:]),
                 "code after a genuine barrier": (BARRIER, barrier + b"\x31\xc0\xc3"),
                 "only the end of a barrier": (BARRIER, b"\xf3\xc3" + barrier[2:]),
                 "a barrier over another function": (FN, barrier),
                 "a barrier over the filler": (0x600, barrier),
                 "a return in an address field": (BARRIER, barrier[:8] + b"\xf0\xf0\xf0\xf0\x31\xc0\xc3\xf0" + barrier[16:]),
                 "a barrier over one that is only copied from": (SHORT, filled(LONG_CODE)),
                 "getter over another function": (FN, GETTER64),
                 "getter that returns a constant": (GETTER, b"\xb8\x57\x00\x07\x80\xc3"),
                 "getter with a slot outside the TEB's": (GETTER, GETTER64[:5] + struct.pack("<I", 0x60) + b"\xc3"),
                 "getter and a byte after it": (GETTER, GETTER64 + b"\xc3"),
                 "slot read turned into a return": (INLINE, b"\xc3"),
                 "slot read outside the TEB's slots": (INLINE + 5, struct.pack("<I", 0x30)),
                 "slot read not on a slot": (INLINE + 5, struct.pack("<I", 0x14B1)),
                 "slot and the next instruction": (INLINE + 5, SLOT + b"\xc3")}
        for what, change in cases.items():
            with self.subTest(what=what):
                self.assertEqual(rules(scan([change])), [("modified-code", "high")])

    def test_a_splice_of_two_barriers_is_high(self):
        # review of F3b: a 0xC3 among the free bytes of an address field was taken for a return, a barrier was compared
        # past its end into the function after it, and two barriers could be joined at a return in the middle of one
        ret_in_field = filled(LONG_CODE)[:24] + b"\x00\x10\xc3\0\0\0\0\0"
        cases = {"0xC3 in an address field, then the function after a barrier":
                 ret_in_field + PADDED_CODE[32:] + PATCHES["xor eax, eax; ret"],
                 "0xC3 in an address field, then the end of a barrier": ret_in_field + PADDED_CODE[32:],
                 "the function after a complete barrier": filled(PADDED_CODE) + PATCHES["xor eax, eax; ret"],
                 "joined at a return in the middle": filled(SHORT_CODE)[:44] + LONG_CODE[44:]}
        for what, code in cases.items():
            with self.subTest(what=what):
                self.assertEqual(rules(scan([(BARRIER, code)])), [("modified-code", "high")])
        self.assertEqual(rules(scan([(BARRIER, filled(PADDED_CODE))])), INFO)

    def test_the_same_in_x86(self):
        stub = reg32(CODE32, 0)
        cases = {"code in the filler": (STUB32, b"\x31\xc0\xc3"), "a stub that returns early": (STUB32, stub[:2] + b"\xc3" + stub[3:]),
                 "a stub for edx": (STUB32, reg32(CODE32, 2)), "a stub over a function": (FN, stub),
                 "past the data word": (WORD, b"\x31\xc0\xc3\x90\xc3"), "getter elsewhere": (FN, GETTER32)}
        for what, change in cases.items():
            with self.subTest(what=what):
                self.assertEqual(rules(scan([change], FW32, True)), [("modified-code", "high")])

    def test_a_patch_that_reads_as_a_data_pointer_is_not_skipped(self):
        # ret; then bytes that make the aligned word the address of memory the attacker mapped, or a small number
        base = 0x7F3100000000
        data = [Region(base, 0x1000, base, 4, 4, MEM_PRIVATE)]
        found = scan([(FN, (base + 0xC3).to_bytes(8, "little"))], extra=data)
        self.assertEqual(rules(found), [("modified-code", "high")])

    def test_a_jump_inside_the_module_is_not_called_a_hook_by_the_runtime(self):
        jump = b"\xe9" + struct.pack("<i", ZERO - EXPORT - 5)                     # to `xor rax, rax; ret`
        self.assertEqual(rules(scan([(EXPORT, jump)])), [("inline-hook", "high")])
        self.assertEqual(rules(scan([(FN, b"\xe9" + struct.pack("<i", ZERO - FN - 5))])), [("modified-code", "high")])
        # by way of private memory: that memory is the patch's too, not explained by the runtime's name
        far = BASE + 0x100000
        for path in (FW, r"C:\Users\v\AppData\Local\Temp\clr.dll"):
            for at in (EXPORT, FN):
                with self.subTest(path=path, at=at):
                    found = scan([(at, b"\xe9" + struct.pack("<i", far - BASE - 0x1000 - at - 5)),
                                  (far - BASE - 0x1000, b"\xe9" + struct.pack("<i", BASE + 0x1000 + ZERO - far - 5))],
                                 path, extra=[Region(far, 0x1000, far, 0x20, 0x20, MEM_PRIVATE)])
                    self.assertEqual(rules(found), [("inline-hook", "high")])
        # a return, and behind it a jump that never runs, which the search for a late jump finds
        self.assertEqual(rules(scan([(EXPORT, b"\x31\xc0\xc3\xeb\x02")])), [("inline-hook", "high")])

    def test_kilobytes_overwritten_are_stomping(self):
        self.assertEqual(rules(scan([(0x40, b"\x90" * 0x700)]))[0], ("modified-code", "critical"))

    def test_a_runtime_whose_own_changes_were_not_measured_is_medium_and_says_so(self):
        found = scan([(FN, b"\xc3")], JVM)
        self.assertEqual(rules(found), [("modified-code", "medium")])
        self.assertIn("not measured", found[0].evidence["uncertain"])
        self.assertEqual(rules(scan([(EXPORT, b"\xc3")], JVM)), [("inline-hook", "high")])
        self.assertEqual(rules(scan([(0x40, b"\x90" * 0x700)], JVM))[0], ("modified-code", "critical"))

    def test_outside_the_install_location_nothing_is_the_runtimes_own(self):
        found = scan([(BARRIER, filled(SHORT_CODE))], r"C:\Users\v\AppData\Local\Temp\clr.dll")
        self.assertEqual(rules(found), [("modified-code", "high")])


if __name__ == "__main__":
    unittest.main()
