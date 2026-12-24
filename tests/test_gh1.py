"""GH-1 (phase 4, open): a JIT engine or Chromium's sandbox in a process lowered findings for the whole process, so
injected code inside a genuine, installed powershell.exe or Chrome inherited the lowering. Each case here is a
synthetic, labelled process snapshot (nothing is injected, no real process is read) with the JIT host genuine by
the install-location rule, so that only the per-finding judgment decides. Runs on any OS."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ghosthunter.analyze import Context, analyze  # noqa: E402
from ghosthunter.model import MEM_IMAGE, MEM_PRIVATE, Process, Region, Thread  # noqa: E402
from pebuild import make_pe  # noqa: E402
from test_analyze import DLL_CODE, EXE_BASE, EXE_PE, Memory, image_regions, load, rules  # noqa: E402

RX, RWX, R, RW = 0x20, 0x40, 0x02, 0x04
NT, NT_BASE = r"C:\Windows\System32\ntdll.dll", 0x7FFA00000000
TEB, STACK = 0x30000000, 0x31000000
A1, A2 = 0x20000000, 0x22000000                     # private allocations
HOSTS = {   # synthetic: (name, image path, runtime modules)
    "native": ("app.exe", r"C:\app\app.exe", []),
    "powershell": ("powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                   [r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll",
                    r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clrjit.dll"]),
    "chrome": ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               [r"C:\Program Files\Google\Chrome\Application\120.0.6099.71\chrome.dll"]),
}
STUB = bytes.fromhex("fc4883e4f0e8c0000000")
EXPORTS = {"NtOpenFile": 0x1000, "NtCreateFile": 0x1020, "NtWriteVirtualMemory": 0x1030}


def code(ret_off=None, head=b"", size=0x1000):
    """plain code; a call instruction ends just before ret_off"""
    b = bytearray(b"\x90" * size)
    b[:len(head)] = head
    if ret_off is not None:
        b[ret_off - 5:ret_off] = b"\xe8\0\0\0\0"
    return bytes(b)


def scan(host, allocs=(), threads=(), stack=(), hooks=(), iat=None, cor20=None):
    """allocs: [(base, alloc_protect, protect, bytes)] private; threads: [(tid, start)] besides thread 5, whose stack
    holds `stack`; hooks: [(ntdll export, destination)]; iat: a destination for the program's first import slot;
    cor20: (index in the host's modules, clr_header-style overrides): that module gets a PE header and a COR20"""
    name, path, mods = HOSTS[host]
    mem = Memory()
    nt_pe = make_pe(DLL_CODE, relocs=[0x1010], exports=EXPORTS)
    exe_pe = EXE_PE
    if iat is not None:                          # an import address table over the program's second section
        exe_pe = bytearray(EXE_PE)
        struct.pack_into("<II", exe_pe, 0x80 + 24 + 112 + 12 * 8, 0x2000, 0x10)
        exe_pe = bytes(exe_pe)
    regions = image_regions(EXE_BASE, path, load(mem, EXE_BASE, exe_pe)) + image_regions(NT_BASE, NT, load(mem, NT_BASE, nt_pe))
    regions += [Region(0x7FFB00000000 + i * 0x100000, 0x1000, 0x7FFB00000000 + i * 0x100000, 0x80, R, MEM_IMAGE, m)
                for i, m in enumerate(mods)]
    if cor20 is not None:
        i, kw = cor20
        base, hdr = 0x7FFB00000000 + i * 0x100000, bytearray(make_pe(b"\x90")[:0x200])
        struct.pack_into("<II", hdr, 0x80 + 24 + 112 + 14 * 8, kw.get("rva", 0x400), kw.get("size", 0x48))
        mem.put(base, bytes(hdr))
        mem.put(base + 0x400, struct.pack("<IHH", kw.get("cb", 0x48), kw.get("major", 2), 5).ljust(0x48, b"\0"))
    for base, ap, p, data in allocs:
        mem.put(base, data)
        regions.append(Region(base, len(data), base, ap, p, MEM_PRIVATE))
    mem.put(TEB, struct.pack("<QQQ", 0, STACK + 0x2000, STACK))
    mem.put(STACK, struct.pack(f"<{len(stack)}Q", *stack).ljust(0x2000, b"\0"))
    proc = Process(4242, name, path, regions, [Thread(5, NT_BASE + 0x1000, TEB)] + [Thread(t, s) for t, s in threads],
                   EXE_BASE, False, mem.read, mem.private_pages)
    for fn, dest in hooks:
        mem.write(NT_BASE + EXPORTS[fn], b"\xff\x25\x00\x00\x00\x00" + dest.to_bytes(8, "little"))
    if iat is not None:
        mem.write(EXE_BASE + 0x2000, iat.to_bytes(8, "little"))
    files = {path.lower(): exe_pe, NT.lower(): nt_pe}

    def read(p):
        if p.lower() in files:
            return files[p.lower()]
        raise FileNotFoundError(p)
    return analyze(proc, Context(read_file=read))


def on(found, base, size=0x1000000):
    return [f for f in found if f.address is not None and base <= f.address < base + size]


class MarkedAllocationsAreNeverLowered(unittest.TestCase):
    # Each test fails on the phase-4 tree (b5ef4585): there the genuine host's lowering reached these allocations.

    def test_a_thread_start_in_private_memory_stays_critical_in_a_genuine_host(self):
        for host in ("powershell", "chrome"):
            for prot in (RX, RWX):
                with self.subTest(host=host, prot=prot):
                    found = scan(host, [(A1, prot, prot, code())], threads=[(7, A1 + 0x10)])
                    self.assertEqual(rules(found), [("thread-start", "critical")])        # phase 4: high
                    ev = found[0].evidence
                    self.assertNotIn("lowered_by", ev)
                    self.assertIn("JIT engine", ev["jit_engine"])
                    self.assertIn("own modules", ev["not_lowered"])

    def test_mixed_legitimate_and_suspicious_threads(self):
        # thread 5 runs JIT-like code in A2 (lowered, as before); thread 7 started in A1 and waits there after a call
        found = scan("powershell", [(A1, RX, RX, code(0x105)), (A2, RX, RX, code(0x205))],
                     threads=[(7, A1 + 0x10)], stack=[A2 + 0x205, A1 + 0x105])
        self.assertEqual(rules(on(found, A1)), [("thread-start", "critical")])     # phase 4: high + stack-return info
        self.assertEqual(sorted(rules(on(found, A2))), [("stack-return", "medium"), ("unbacked-exec", "medium")])  # H1 floor

    def test_a_return_into_a_stub_pe_or_hook_destination_is_not_lowered(self):
        pe = bytearray(make_pe(b"\xc3").ljust(0x3000, b"\x90"))
        pe[0x2100 - 5:0x2100] = b"\xe8\0\0\0\0"
        cases = {"stub": ([(A1, RWX, RWX, code(0x105, STUB))], [A1 + 0x105], [], "shellcode"),
                 "pe": ([(A1, RX, RX, bytes(pe))], [A1 + 0x2100], [], "PE image"),
                 "hook": ([(A1, RX, RX, code(0x105))], [A1 + 0x105], [("NtWriteVirtualMemory", A1 + 0x40)], "hook")}
        for host in ("powershell", "chrome"):
            for what, (allocs, stack, hooks, why) in cases.items():
                with self.subTest(host=host, what=what):
                    found = scan(host, allocs, stack=stack, hooks=hooks)
                    self.assertTrue(all(f.severity == "critical" for f in on(found, A1) + found if f.rule != "unbacked-exec"),
                                    rules(found))                                 # phase 4: stack-return info
                    ret = [f for f in found if f.rule == "stack-return"]
                    self.assertEqual(len(ret), 1)
                    self.assertIn(why, ret[0].evidence["not_lowered"])
                    self.assertNotIn("lowered_by", ret[0].evidence)

    def test_a_masked_aligned_return_into_a_marked_allocation_is_not_skipped(self):
        # in a JIT host an 8-byte aligned value into once-executable RW memory was skipped as a .NET object pointer,
        # also in an allocation a thread started in
        found = scan("powershell", [(A1, RWX, RW, code())], threads=[(7, A1 + 0x10)], stack=[A1 + 0x40])
        self.assertEqual(rules(found), [("thread-start", "critical"), ("stack-return", "critical")])   # phase 4: high only

    def test_a_sleep_masked_pe_or_stub_allocation_is_marked_too(self):
        # q5-qa review of unit 01 (M1): allocated RWX and now RW (sleep masking), holding a PE image or starting with a
        # stub, was not marked: a masked return there was low, and an 8-byte aligned one was skipped
        pe = make_pe(b"\xc3").ljust(0x3000, b"\0")
        for host in ("powershell", "chrome"):
            for what, data, value in (("pe", pe, A1 + 0x2017), ("pe, aligned", pe, A1 + 0x2040),
                                      ("stub", code(None, STUB), A1 + 0x17)):
                with self.subTest(host=host, what=what):
                    found = scan(host, [(A1, RWX, RW, data)], stack=[value])
                    self.assertEqual(rules(found), [("stack-return", "critical")])      # unit 01: low / nothing
                    self.assertIn("PE image" if what.startswith("pe") else "shellcode", found[0].evidence["not_lowered"])

    def test_chromium_sandbox_hook_into_a_marked_allocation_is_critical(self):
        for what, allocs, threads in (("thread", [(A1, RX, RX, code())], [(7, A1 + 0x10)]),
                                      ("stub", [(A1, RWX, RWX, code(None, STUB))], [])):
            with self.subTest(what=what):
                found = scan("chrome", allocs, threads=threads, hooks=[("NtOpenFile", A1 + 0x40)])
                hook = [f for f in found if f.rule == "inline-hook"]
                self.assertEqual(rules(hook), [("inline-hook", "critical")])          # phase 4: low
                self.assertIn("Chromium: chrome.dll is loaded", hook[0].evidence["not_lowered"])
                self.assertNotIn("lowered_by", hook[0].evidence)

    def test_a_sandbox_hook_into_an_allocation_an_import_slot_leads_into_is_critical(self):
        # q5-qa review of unit 01 (M2): the import table was read after the hooks, so this hook stayed low
        found = scan("chrome", [(A1, RX, RX, code())], hooks=[("NtOpenFile", A1 + 0x40)], iat=A1 + 0x80)
        self.assertEqual(sorted(rules(found)), [("iat-hook", "critical"), ("inline-hook", "critical")])
        hook = [f for f in found if f.rule == "inline-hook"][0]
        self.assertIn("an import slot leads into this allocation (Chromium: chrome.dll", hook.evidence["not_lowered"])

    def test_a_return_into_the_memory_of_a_sandbox_lowered_hook_keeps_the_jit_level(self):
        # q5-qa review of unit 01 (M3): the hook was low ("expected") and a return after a call into its destination
        # critical ("injected") on the same memory. The broker's memory is judged as the hook is: phase 4's level
        found = scan("chrome", [(A1, RX, RX, code(0x105))], hooks=[("NtOpenFile", A1 + 0x40)], stack=[A1 + 0x105])
        # q5-qa R1 (review of 01-03): at the hook's level, not the V8 heap's info (that memory is the broker's thunks)
        self.assertEqual(sorted(rules(found)), [("inline-hook", "low"), ("stack-return", "low")])
        ret = [f for f in found if f.rule == "stack-return"][0]
        self.assertIn("a hook lowered as Chromium's sandbox leads into", ret.evidence["lowered_by"])
        self.assertIn("not measured on real Chrome children", ret.evidence["not_measured"])
        # masked, and 8-byte aligned (the JIT's object-pointer skip does not apply to the broker's memory)
        found = scan("chrome", [(A1, RWX, RW, code())], hooks=[("NtOpenFile", A1 + 0x40)], stack=[A1 + 0x100])
        self.assertEqual(sorted(rules(found)), [("inline-hook", "low"), ("stack-return", "low")])
        # a non-sandbox hook into the same memory: both critical, as before
        found = scan("chrome", [(A1, RX, RX, code(0x105))], hooks=[("NtWriteVirtualMemory", A1 + 0x40)], stack=[A1 + 0x105])
        self.assertEqual(sorted(rules(found)), [("inline-hook", "critical"), ("stack-return", "critical")])

    def test_a_genuine_runtime_dll_in_a_program_from_a_user_folder_lends_only_the_by_name_level(self):
        # q5-qa INFO-1: evil.exe in Downloads loading the installed clrjit.dll got full JIT trust for its own code
        HOSTS["evil"] = ("evil.exe", r"C:\Users\v\Downloads\evil.exe",
                         [r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clrjit.dll"])
        self.addCleanup(HOSTS.pop, "evil")
        found = scan("evil", [(A2, RX, RX, code(0x205))], stack=[A2 + 0x205])
        self.assertEqual(sorted(rules(found)), [("stack-return", "medium"), ("unbacked-exec", "low")])  # 03: info, info
        self.assertIn("is not at an install location and has no CLR header",
                      [f for f in found if f.rule == "stack-return"][0].evidence["lowered_by"])

    def test_outside_a_jit_host_a_return_into_sandbox_hook_memory_stays_critical(self):
        # q5-qa review of 05 (gh1_broker_nonjit): rundll32 with the genuine chrome_elf.dll (a Chromium module, not a
        # JIT one) and an NtOpenFile hook into private code was critical on phase 4 and 04, low on 05
        HOSTS["rundll32"] = ("rundll32.exe", r"C:\Windows\System32\rundll32.exe",
                             [r"C:\Program Files\Google\Chrome\Application\chrome_elf.dll"])
        self.addCleanup(HOSTS.pop, "rundll32")
        found = scan("rundll32", [(A1, RX, RX, code(0x105))], hooks=[("NtOpenFile", A1 + 0x40)], stack=[A1 + 0x105])
        self.assertEqual([f.severity for f in found if f.rule == "stack-return"], ["critical"])

    def test_a_return_into_an_unverified_chromiums_broker_memory_is_medium_like_its_hook(self):
        HOSTS["chrome-temp"] = ("chrome.exe", r"C:\Users\v\AppData\Local\Temp\c\chrome.exe",
                                [r"C:\Users\v\AppData\Local\Temp\c\chrome.dll"])
        self.addCleanup(HOSTS.pop, "chrome-temp")
        found = scan("chrome-temp", [(A1, RX, RX, code(0x105))], hooks=[("NtOpenFile", A1 + 0x40)], stack=[A1 + 0x105])
        self.assertEqual(sorted(r for r in rules(found) if r[0] != "unbacked-exec"),
                         [("inline-hook", "medium"), ("stack-return", "medium")])

    def test_only_the_programs_own_assembly_with_a_real_cor20_header_lends_trust(self):
        # q5-qa review of 04: M1, a CLR-header DLL dropped next to the program under another name restored full
        # trust; M2, any non-zero data directory 14 counted as a CLR header (size 1, rva 0)
        exe = r"C:\Users\v\AppData\Local\App\app.exe"
        coreclr = r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.11\coreclr.dll"
        self.addCleanup(HOSTS.pop, "apphost", None)
        for dll, cor, trusted in (("app.dll", {}, True), ("evil.dll", {}, False), ("app.dll", {"size": 1}, False),
                                  ("app.dll", {"rva": 0}, False), ("app.dll", {"cb": 0}, False),
                                  ("app.dll", {"major": 1}, False)):
            with self.subTest(dll=dll, cor=cor):
                HOSTS["apphost"] = ("app.exe", exe, [coreclr, exe[:-7] + dll])
                found = scan("apphost", [(A2, RX, RX, code(0x205))], stack=[A2 + 0x205], cor20=(1, cor))
                ret, = [f for f in found if f.rule == "stack-return"]
                self.assertEqual((ret.severity, "uncertain" in ret.evidence), ("medium", trusted))
                if trusted:
                    self.assertIn("app.dll has a CLR header (COR20 at RVA 0x400", ret.evidence["lowered_by"])

    def test_an_installed_program_with_a_runtime_dll_lowers_nothing_below_medium(self):
        # q5-qa H1 (trust_gate rows): any installed program a runtime DLL is loaded into (rundll32, an injector's
        # LoadLibrary in notepad, cmd with a GAC CLR DLL) had unmarked private code lowered to info
        clrjit = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clrjit.dll"
        gac = r"C:\Windows\Microsoft.NET\assembly\GAC_MSIL\System\v4.0_4.0.0.0__b77a5c561934e089\System.dll"
        self.addCleanup(HOSTS.pop, "h1", None)
        for exe, mods in ((r"C:\Windows\System32\rundll32.exe", [clrjit]), (r"C:\Windows\System32\notepad.exe", [clrjit]),
                          (r"C:\Windows\System32\cmd.exe", [gac, clrjit])):
            with self.subTest(exe=exe):
                HOSTS["h1"] = (exe.rsplit("\\", 1)[1], exe, mods)
                found = scan("h1", [(A2, RX, RX, code(0x205))], stack=[A2 + 0x205])
                self.assertEqual(sorted(rules(found)), [("stack-return", "medium"), ("unbacked-exec", "medium")])
                for f in found:
                    self.assertIn("memory shape not verified", f.evidence["uncertain"])

    def test_chromiums_sandbox_needs_chromiums_layout(self):
        # q5-qa F2 (review of 08): notepad with the genuine chrome.dll and an NtOpenFile hook into shellcode gave the
        # hook low and a return there low; chrome.dll must sit beside the program or in a version folder of it
        HOSTS["np-chrome"] = ("notepad.exe", r"C:\Windows\System32\notepad.exe",
                              [r"C:\Program Files\Google\Chrome\Application\120.0.6099.71\chrome.dll"])
        self.addCleanup(HOSTS.pop, "np-chrome")
        found = scan("np-chrome", [(A1, RX, RX, code(0x105))], hooks=[("NtOpenFile", A1 + 0x40)], stack=[A1 + 0x105])
        self.assertEqual(sorted(r for r in rules(found) if r[0] != "unbacked-exec"),
                         [("inline-hook", "medium"), ("stack-return", "medium")])
        hook, = [f for f in found if f.rule == "inline-hook"]
        self.assertIn("but not from C:\\Windows\\System32\\notepad.exe's folder", hook.evidence["lowered_by"])

    def test_a_runtimes_own_patch_is_info_only_inside_the_module_at_its_install_location(self):
        # q5-qa F3 (gh1_selfpatch_hook): a jump into private memory written into clr.dll, or int3 in a clr.dll in
        # Temp, was "patched its own code" (info) by name alone. F3b: int3, or a jump inside the module, in the
        # genuine clr.dll stayed info (its own changes: tests/test_runtime_patch.py)
        from ghosthunter.model import Process as P, Region as Rg
        from test_analyze import DLL_CODE, EXE as X, EXE_BASE as XB, EXE_PE as XPE
        MB = 0x7FFB00000000
        fw, temp = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll", r"C:\Users\v\AppData\Local\Temp\clr.dll"
        jmp_out = b"\xff\x25\x00\x00\x00\x00" + (A1 + 0x10).to_bytes(8, "little")
        jmp_in = b"\xff\x25\x00\x00\x00\x00" + (MB + 0x1020).to_bytes(8, "little")
        for path, patch, want in ((fw, jmp_out, ("inline-hook", "critical")), (fw, b"\xcc" * 4, ("inline-hook", "high")),
                                  (fw, jmp_in, ("inline-hook", "high")), (temp, b"\xcc" * 4, ("inline-hook", "high")),
                                  (temp, jmp_out, ("inline-hook", "critical"))):
            with self.subTest(path=path, patch=patch[:2]):
                mem = Memory()
                pe = make_pe(DLL_CODE, relocs=[0x1010], exports={"DoWork": 0x1000, "Other": 0x1020})
                nt_pe = make_pe(DLL_CODE, relocs=[0x1010], exports=EXPORTS)
                regions = (image_regions(XB, X, load(mem, XB, XPE)) + image_regions(MB, path, load(mem, MB, pe))
                           + image_regions(NT_BASE, NT, load(mem, NT_BASE, nt_pe)))
                mem.put(A1, b"\x90" * 0x1000)
                regions.append(Rg(A1, 0x1000, A1, RX, RX, MEM_PRIVATE))
                mem.write(MB + 0x1000, patch)
                proc = P(4242, "app.exe", X, regions, [], XB, False, mem.read, mem.private_pages)
                files = {X.lower(): XPE, path.lower(): pe, NT.lower(): nt_pe}
                found = analyze(proc, Context(read_file=lambda f: files[f.lower()]))
                self.assertEqual([r for r in rules(found) if r[0] != "unbacked-exec"], [want])

    def test_controls_the_same_cases_without_a_jit_and_the_sandbox_case_alone(self):
        found = scan("native", [(A1, RX, RX, code())], threads=[(7, A1 + 0x10)])
        self.assertEqual(rules(found), [("thread-start", "critical")])
        self.assertNotIn("not_lowered", found[0].evidence)
        found = scan("chrome", [(A1, RX, RX, code())], hooks=[("NtOpenFile", A1 + 0x40)])
        self.assertEqual(rules([f for f in found if f.rule == "inline-hook"]), [("inline-hook", "low")])


if __name__ == "__main__":
    unittest.main()
