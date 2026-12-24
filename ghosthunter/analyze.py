"""From a process snapshot to findings. Each check looks for one thing the Windows loader would never
have done on its own:

  pe-in-memory      a PE image sitting in private memory (reflective / manual mapping)
  thread-start      a thread that began in memory no file stands behind (classic injection)
  shellcode         executable memory that starts like a well-known shellcode stub
  hollowed          the process's main image is not the file it was started from (process hollowing)
  inline-hook       an exported function whose first bytes were rewritten into a jump
  iat-hook          an import table entry pointing into memory no file stands behind
  modified-code     code pages of a DLL that differ from the DLL on disk (module stomping, patching)
  phantom-module    a DLL mapped from a file that no longer exists (doppelganging, phantom hollowing)
  unbacked-exec     the rest of the executable memory without a file behind it (JIT engines do this too)
  stack-return      a thread's stack returns into memory no file stands behind, or into code that was made
                    non-executable while the thread waits (sleep masking)
"""

from __future__ import annotations

import bisect
import itertools
import ntpath
import os
import re
import struct
from dataclasses import dataclass, field

from . import pe as pelib
from .files import local_path
from .model import (EXECUTABLE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, WRITABLE_EXEC, Finding, Module, Process,
                    Region, prot_name)

# Engines that legitimately write and run code in private memory.
JIT_MODULES = {"clrjit.dll", "coreclr.dll", "clr.dll", "mscorwks.dll", "jvm.dll", "v8.dll", "libcef.dll",
               "chrome.dll", "msedge.dll", "chakra.dll", "jscript9.dll", "edgehtml.dll", "mono-2.0-bdwgc.dll",
               "mono.dll", "libmonosgen-2.0.dll", "node.dll", "qt6qml.dll", "qt5qml.dll", "mozjs.dll", "xul.dll",
               "luajit.dll", "lua51.dll", "msedgewebview2.exe", "mrt100_app.dll", "mshtml.dll"}
JIT_PROCESSES = {"node.exe", "java.exe", "javaw.exe", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
                 "opera.exe", "msedgewebview2.exe", "powershell.exe", "pwsh.exe", "dotnet.exe", "code.exe",
                 "cursor.exe", "slack.exe", "discord.exe", "teams.exe", "ms-teams.exe", "spotify.exe", "claude.exe",
                 "electron.exe", "obsidian.exe", "notion.exe", "figma.exe", "whatsapp.exe", "steamwebhelper.exe"}
V8_MARKERS = ("v8_context_snapshot.bin", "snapshot_blob.bin", "icudtl.dat")
CHROMIUM_MODULES = {"chrome.dll", "msedge.dll", "libcef.dll", "chrome_elf.dll", "msedge_elf.dll"}
# ntdll functions Chromium's sandbox broker rewrites in every sandboxed child (sandbox/win/src/interceptors.h).
CHROMIUM_SANDBOX_NT = {
    "NtMapViewOfSection", "NtUnmapViewOfSection", "NtSetInformationThread", "NtOpenThreadToken",
    "NtOpenThreadTokenEx", "NtOpenProcessToken", "NtOpenProcessTokenEx", "NtCreateFile", "NtOpenFile",
    "NtQueryAttributesFile", "NtQueryFullAttributesFile", "NtSetInformationFile", "NtOpenThread", "NtOpenProcess",
    "NtOpenSection", "NtCreateSection", "NtOpenKey", "NtOpenKeyEx", "NtCreateKey", "NtOpenEvent", "NtCreateEvent",
    "NtOpenMutant", "NtCreateMutant", "NtOpenSemaphore", "NtCreateSemaphore",
}

# Runtimes that rewrite their own code while they run (GC write barriers, lazily bound imports).
SELF_PATCHING = {"clr.dll", "coreclr.dll", "mscorwks.dll", "msys-2.0.dll", "cygwin1.dll", "jvm.dll", "mono-2.0-bdwgc.dll"}
# The two whose own changes are known from the bytes (_runtime_patch): clr.dll 4.8 (x64, x86) and coreclr.dll 8 and 10,
# workstation and server GC, concurrent or not, 10 MB and 1.5 GB heaps. Any other change there is not the runtime's.
MEASURED_RUNTIMES = {"clr.dll", "coreclr.dll"}

# Starts of widely published shellcode stubs (Metasploit/Cobalt Strike style API-hashing loaders).
STUBS = [
    (bytes.fromhex("fc4883e4f0e8"), "x64 API-hashing stager prologue (cld; and rsp,-16; call)"),
    (bytes.fromhex("fce8820000006089e5"), "x86 API-hashing stager prologue (cld; call; pushad; mov ebp,esp)"),
    (bytes.fromhex("fce8890000006089e5"), "x86 API-hashing stager prologue (cld; call; pushad; mov ebp,esp)"),
    (bytes.fromhex("4d5a41525548"), "reflective loader stub in a PE header ('MZARUH')"),
    (bytes.fromhex("4d5ae800000000"), "reflective loader stub in a PE header (MZ; call $+5)"),
]


HEADERS = 0x10000                 # read from each file for its section table and data directories
MAX_IMAGE_FILE = 512 << 20        # a file is read whole only to compare changed code; the largest seen was 365 MB


@dataclass
class Context:
    """Caches shared across processes: the headers of each DLL on disk, and for the DLLs whose code changed,
    their import ranges, exports and the expected code of each mapping. Whole files are not kept: a machine
    maps gigabytes of them, and only the few with changed pages are compared."""
    files: dict[str, pelib.PE | None] = field(default_factory=dict)
    images: dict[tuple[str, int, int], bytes] = field(default_factory=dict)
    tables: dict[str, tuple[list[tuple[int, int]], list[int], dict[int, str]]] = field(default_factory=dict)
    barriers: dict[tuple[str, int, int], dict[int, bytes]] = field(default_factory=dict)
    read_file: object = None

    def _parse(self, path: str, size: int) -> pelib.PE | None:
        try:
            if self.read_file:
                data = self.read_file(path)[:size]
            elif local_path(path) is None:
                return None
            else:
                with open(path, "rb") as fh:
                    data = fh.read(size)
            return pelib.parse(data)
        except (OSError, pelib.PEError, struct.error):
            return None

    def pe(self, path: str) -> pelib.PE | None:
        """The file's headers: sections, data directories, preferred base."""
        key = path.lower()
        if key not in self.files:
            pe = self._parse(path, HEADERS)
            if pe is not None:
                pe.data = pe.data[:pe.size_of_headers]
            self.files[key] = pe
        return self.files[key]

    def image(self, path: str, end: int) -> pelib.PE | None:
        """The file up to the end of its last section (an installer's overlay is never read)."""
        return self._parse(path, end)


# Where a JIT engine or JIT host is installed: a file of that name anywhere else (a user folder, another drive) may be
# anything, so its name alone lowers less. Path strings only, as the process lists them: never opened or resolved.
_JIT_HOME = re.compile(r"windows\\(system32|syswow64)\\(windowspowershell\\v1\.0\\)?[^\\]+"
                       r"|windows\\microsoft\.net\\framework(64)?\\v[0-9.]+\\[^\\]+|program files( \(x86\))?\\.+")
_NTDLL = re.compile(r"([a-z]):\\windows\\(system32|syswow64)\\ntdll\.dll")
UNVERIFIED = "JIT host by name only; location not verified"
RUNTIME_FLOOR = ("runtime-trusted process; memory shape not verified: an injector can make an installed program load "
                 "a runtime DLL, so this is not lowered below medium")


ALIGNED = ("the value is 8-byte aligned: a pointer to an object the runtime keeps in this memory (.NET has data in pages it "
           "reserved as executable) looks the same, and so does one return address in eight")


def _normal(path: str | None) -> str:
    p = (path or "").replace("/", "\\").lower()
    for prefix in ("\\\\?\\", "\\??\\"):
        p = p.removeprefix(prefix)
    # a "." or ".." component could walk out of the install folder: such a path is never taken as installed
    return "" if any(part in (".", "..") for part in p.split("\\")) else p


def _installed(proc: Process, path: str | None) -> bool:
    """`path` is under Windows' or Program Files' install folders on the drive of the process's own ntdll.dll (every
    ntdll.dll it maps on one drive, in System32 or SysWOW64), and no other module of the process has the same path."""
    ntdll = [_NTDLL.fullmatch(_normal(m.path)) for m in proc.modules if m.name.lower() == "ntdll.dll"]
    drives = {m.group(1) for m in ntdll if m}
    p = _normal(path)
    if not (ntdll and all(ntdll) and len(drives) == 1 and p.startswith(drives.pop() + ":\\")):
        return False
    return bool(_JIT_HOME.fullmatch(p[3:])) and sum(_normal(m.path) == p for m in proc.modules) <= 1


DOTNET_RUNTIMES = {"clr.dll", "clrjit.dll", "coreclr.dll", "mscorwks.dll"}


def _il_only(proc: Process, m: Module, pe: pelib.PE) -> bool:
    """The file's data directory 14 leads, in the mapped image, to a COR20 header (cb 0x48) flagged IL-only."""
    if len(pe.dirs) <= 14 or not pe.dirs[14][1] or pe.dirs[14][0] + 0x48 > m.size:
        return False
    cor = proc.read(m.base + pe.dirs[14][0], 0x14)
    return len(cor) == 0x14 and struct.unpack_from("<I", cor)[0] == 0x48 and bool(struct.unpack_from("<I", cor, 0x10)[0] & 1)


def _cor20(proc: Process, m: Module) -> str:
    """Why module `m`'s mapped header leads to an IMAGE_COR20_HEADER, or '': data directory 14 inside the image,
    cb 0x48 and MajorRuntimeVersion 2, read from memory. A forger can write such a header; a stray dir-14 entry
    (size 1, rva 0) is not one."""
    try:
        pe = pelib.parse(proc.read(m.base, 0x1000))
    except (pelib.PEError, struct.error):
        return ""
    if len(pe.dirs) <= 14:
        return ""
    rva, size = pe.dirs[14]
    if not (0 < rva and rva + 0x48 <= min(m.size, pe.size_of_image) and size >= 0x48):
        return ""
    head = proc.read(m.base + rva, 6)
    if len(head) < 6 or struct.unpack("<IH", head) != (0x48, 2):
        return ""
    return f"{m.name} has a CLR header (COR20 at RVA {rva:#x}, read from memory)"


def _managed(proc: Process) -> str:
    """An image with a CLR header that is the program, or is the program's own name with .dll in its folder (the
    assembly a .NET apphost maps: app.exe runs app.dll, measured on .NET 8), or ''."""
    exe = _normal(proc.path)
    if not exe:
        return ""
    stem = ntpath.splitext(exe)[0] + ".dll"
    for m in proc.modules:
        if _normal(m.path) in (exe, stem) and (why := _cor20(proc, m)):
            return why
    return ""


def _program_uses(proc: Process, engine: str) -> str:
    """Why the program itself is one that runs `engine` (a JIT module at its install location), or '': any program can
    load a genuine runtime DLL without running code through it, so the DLL alone is not enough."""
    if _installed(proc, proc.path):
        return f"the program is at {proc.path}"
    if engine.lower() in DOTNET_RUNTIMES and (why := _managed(proc)):
        return why
    return ""


def is_jit_host(proc: Process) -> str:
    """Why this process may run code it generated, or '' when nothing shows it. A JIT engine, a host named like one,
    or V8 files next to a program, whose path is not its install location (see _installed), gives a reason ending
    in UNVERIFIED: the callers lower less for it. So does a JIT engine at its install location in a program that
    neither is at one nor, for .NET, has a CLR header (see _program_uses)."""
    named = ""
    for m in proc.modules:
        if m.name.lower() in JIT_MODULES:
            if _installed(proc, m.path) and (uses := _program_uses(proc, m.name)):
                return f"{m.name} is loaded from {m.path} ({uses})"
            named = named or (f"{m.name} is loaded from {m.path}" + (
                f", but {proc.path} is not at an install location" + (" and has no CLR header"
                                                                     if m.name.lower() in DOTNET_RUNTIMES else "")
                if _installed(proc, m.path) else ""))
    if proc.path and local_path(proc.path):
        folder = os.path.dirname(proc.path)
        marker = next((f for f in V8_MARKERS if os.path.exists(os.path.join(folder, f))), None)
        if marker and _installed(proc, proc.path):
            return f"{marker} is next to the program"
        if marker:              # any program can have such a file put next to it: in a user folder that is a name only
            named = named or f"V8 files next to the program ({marker} in {folder})"
    if proc.name.lower() in JIT_PROCESSES:
        if _installed(proc, proc.path):
            return f"the process is {proc.path} (nothing else shows a JIT engine)"
        named = named or f"the process is named {proc.name}, at {proc.path}"
    return f"{named}: {UNVERIFIED}" if named else ""


CHROMIUM_UNVERIFIED = "Chromium by name only; location not verified"


def is_chromium(proc: Process) -> str:
    """Why this is Chrome, Edge or an Electron/CEF app (the ones whose children run inside Chromium's sandbox), or ''.
    A Chromium module or V8 files whose path is not an install location (see _installed) give a reason ending in
    CHROMIUM_UNVERIFIED: any program can load a DLL of that name or have those files put next to it."""
    named = ""
    for m in proc.modules:
        if m.name.lower() in CHROMIUM_MODULES:
            # q5-qa F2: the DLL must sit in the program's folder or a version folder in it (chrome.exe beside
            # <ver>\chrome.dll): any installed program can load chrome.dll from Program Files
            folder = ntpath.dirname(_normal(proc.path))
            beside = bool(folder) and folder in (ntpath.dirname(_normal(m.path)),
                                                 ntpath.dirname(ntpath.dirname(_normal(m.path))))
            if _installed(proc, m.path) and beside and (uses := _program_uses(proc, m.name)):
                return f"{m.name} is loaded from {m.path} ({uses})"
            named = named or (f"{m.name} is loaded from {m.path}" + (
                "" if not _installed(proc, m.path) else f", but not from {proc.path}'s folder" if not beside else
                f", but {proc.path} is not at an install location"))
    if proc.path and local_path(proc.path):
        folder = os.path.dirname(proc.path)
        try:
            markers = all(os.path.exists(os.path.join(folder, m)) for m in V8_MARKERS[1:])
        except OSError:
            markers = False
        if markers and _installed(proc, proc.path):
            return f"V8 files next to the program in {folder}"
        if markers:
            named = named or f"V8 files next to the program in {folder}"
    return f"{named}: {CHROMIUM_UNVERIFIED}" if named else ""


def _chromium_sandbox(proc: Process, hooks: list) -> str:
    """Every hook is an ntdll stub Chromium's sandbox intercepts, in a Chromium process (the broker did it): why it
    is one, as is_chromium says, or ''."""
    if not hooks or not all(h.module.name.lower() == "ntdll.dll" and h.label in CHROMIUM_SANDBOX_NT for h in hooks):
        return ""
    return is_chromium(proc)


def suspicious(proc: Process) -> dict[int, str]:
    """Allocations (by base) that something besides being executable marks: a thread started there, or it starts
    with a known stub or holds a PE image. A JIT engine in the process lowers nothing that lands in one of them.
    Memory allocated executable counts even when it is not executable now: sleep masking makes it RW."""
    out: dict[int, str] = {}
    for t in proc.threads:
        r = proc.region_at(t.start)
        if r is not None and r.type != MEM_IMAGE:
            out.setdefault(r.alloc_base, f"thread {t.tid} started in this allocation")
        elif r is None and proc.regions:
            out.setdefault(t.start, f"thread {t.tid} started here")
    longest = max(len(stub) for stub, _ in STUBS)
    for base, regs in _allocations(proc).items():
        exec_regs = [r for r in regs if r.executable or r.alloc_protect & EXECUTABLE]
        if not exec_regs or base in out:
            continue
        head = proc.read(base, 0x1000)
        if pelib.looks_like_pe(head) or pelib.headerless_pe(head):
            out[base] = "the allocation holds a PE image"
        elif any((proc.read(r.base, longest) if r.base - base >= len(head) else head[r.base - base:]).startswith(s)
                 for r in exec_regs for s, _ in STUBS):
            out[base] = "the allocation starts like known shellcode"
    return out


def _allocations(proc: Process) -> dict[int, list[Region]]:
    out: dict[int, list[Region]] = {}
    for r in proc.regions:
        if r.type in (MEM_PRIVATE, MEM_MAPPED):
            out.setdefault(r.alloc_base, []).append(r)
    return out


def jump_target(code: bytes, addr: int, read, is64: bool = True) -> int | None:
    """Where a hook's first instruction sends execution, for the usual hook encodings."""
    if len(code) >= 5 and code[0] == 0xE9:
        return (addr + 5 + struct.unpack_from("<i", code, 1)[0]) & (2 ** 64 - 1)
    if len(code) >= 6 and code[0] == 0xFF and code[1] == 0x25:
        disp = struct.unpack_from("<i", code, 2)[0]
        slot = addr + 6 + disp if is64 else disp & 0xFFFFFFFF
        raw = read(slot, 8 if is64 else 4)
        return int.from_bytes(raw, "little") if raw else None
    if len(code) >= 12 and code[:2] == b"\x48\xb8" and code[10:12] == b"\xff\xe0":
        return struct.unpack_from("<Q", code, 2)[0]
    if len(code) >= 13 and code[:2] == b"\x49\xbb" and code[10:13] == b"\x41\xff\xe3":
        return struct.unpack_from("<Q", code, 2)[0]
    if len(code) >= 6 and code[0] == 0x68 and code[5] == 0xC3:
        return struct.unpack_from("<I", code, 1)[0]
    if len(code) >= 2 and code[0] == 0xEB:
        return addr + 2 + struct.unpack_from("<b", code, 1)[0]
    # mov r32, imm32 ; jmp/call r32   (B8+r imm32, FF E0+r / FF D0+r): WOW64 and 32-bit hooks
    if len(code) >= 7 and 0xB8 <= code[0] <= 0xBF and code[5] == 0xFF and code[6] in (0xE0 + code[0] - 0xB8, 0xD0 + code[0] - 0xB8):
        return struct.unpack_from("<I", code, 1)[0]
    return None


# The write barriers a .NET runtime carries in its file, with 0xF0 bytes where it later writes heap addresses. It copies
# one over JIT_WriteBarrier (x64; a barrier itself) or, for each register, into int3 filler (x86; the ecx form is kept).
_BARRIER64 = re.compile(rb"(?:\x48\x89\x11|\x4c\x8b\xc1).{0,6}?[\x48\x49]\xb8\xf0{8}", re.DOTALL)
_JIT_WRITE_BARRIER = bytes.fromhex("488911488bc149b8") + b"\xf0" * 8
_BARRIER32 = re.compile(rb"\x89\x0a\x81\xf9\xf0{4}")
# Its end: the last card byte set to 0xFF and `ret`, with the padding and `rep ret` that mark the end of some.
_BARRIER_END = re.compile(rb"\xff\xc3(?:(?:\x66*\x0f\x1f(?:\x00|\x44\x00\x00|\x80\x00{4}|\x84\x00{5}))+\xf3\xc3)?")
MAX_BARRIER, MAX_BARRIERS = 0x100, 32       # bytes of one copy (the longest measured was 179), copies looked at in a file


def _barrier_copy(live: bytes, need: int, sources: list[bytes], width: int) -> bool:
    """The first `need` bytes of `live` are one of the barriers `sources` from its first byte on, with a user-mode
    address (x86: any value) in each address field that was written. Only after the last byte of a complete barrier may
    the rest of a longer one follow, at its own offset: what an earlier copy left there."""
    ends, todo = {0}, [0]
    while todo:
        pos = todo.pop()
        for src in sources:
            i = pos
            while i < min(len(src), len(live)):
                if src[i:i + width] == b"\xf0" * width and (width == 4 or live[i + 6:i + 8] == b"\0\0"):
                    i += width
                elif src[i] == live[i]:
                    i += 1
                else:
                    break
            if i >= need > pos:
                return True
            if i == len(src) and i not in ends:
                ends.add(i)
                todo.append(i)
    return False


def _runtime_patch(proc: Process, start: int, disk: bytes, sources: dict[int, bytes], a: int, b: int) -> bool:
    """Is the changed run [a, b) of the section at `start` (`disk`: its expected bytes, `sources`: _barriers of them) one
    of the changes clr.dll and coreclr.dll make to themselves? Only what the bytes show, before and after; a change next
    to one is not."""
    n = b - a
    # the thread slot (TlsSlots[0] in the file) in `mov r64, gs:[disp32]`
    if not proc.wow64:
        for d in range(max(a - 3, 5), a + 1):
            op = disk[d - 5:d]
            if b <= d + 4 and op[:1] == b"\x65" and op[1] in (0x48, 0x4C) and op[2] == 0x8B and op[3] & 0xC7 == 4 \
                    and op[4] == 0x25 and disk[d:d + 4] == b"\x80\x14\0\0":
                now = proc.read(start + d - 5, 9)
                return now[:5] == op and _tls_slot(now[5:], 0x1480, 8)
    # a getter of the thread or domain: in the file `jmp short` to `xor eax, eax; ret` and int3 filler
    load, zero, slots, ptr = ((b"\x64\xa1", b"\x33\xc0\xc3", 0xE10, 4) if proc.wow64 else
                              (b"\x65\x48\x8b\x04\x25", b"\x48\x33\xc0\xc3", 0x1480, 8))
    if n == len(load) + 5 and disk[a] == 0xEB and disk[a + 2:b] == b"\xcc" * (n - 2):
        to = a + 2 + struct.unpack_from("<b", disk, a + 1)[0]
        now = proc.read(start + a, n)
        return (to >= 0 and disk[to:to + len(zero)] == zero and now[:len(load)] == load and now[-1:] == b"\xc3"
                and _tls_slot(now[len(load):-1], slots, ptr))
    if proc.wow64:
        # one zero word between a return's filler and more filler: data the runtime keeps there, never run
        w = a & ~3
        if b <= w + 4 and w >= 3 and disk[w - 3:w + 8] == b"\xc3\x90\x90\0\0\0\0\x90\x90\x90\x90":
            return True
        live = bytearray(proc.read(start + a, n))
        if n > MAX_BARRIER or a % 16 or len(live) < 12 or len(live) != n or disk[a:b] != b"\xcc" * n:
            return False
        reg = live[1] >> 3
        if reg in (2, 4) or live[1] != (reg << 3 | 2) or live[3] != 0xF8 | reg:     # edx holds the slot, esp no value
            return False
        live[1], live[3] = 0x0A, 0xF9
        if live[10:12] == bytes((0x81, 0xF8 | reg)):
            live[11] = 0xF9
        return _barrier_copy(bytes(live), n, list(sources.values()), 4)
    # only over JIT_WriteBarrier, the first of its form in clr.dll 4.8 and coreclr.dll 8 (10 changed nothing in place):
    # the runtime reads the other barriers and leaves them as they are
    at = next((s for s in sources if disk.startswith(_JIT_WRITE_BARRIER, s)), None)
    if at is None or a < at or b - at > MAX_BARRIER:
        return False
    live = proc.read(start + at, b - at + 8)            # 8 more: an address field may go on in the next page
    return len(live) >= b - at and _barrier_copy(live, b - at, list(sources.values()), 8)


def _tls_slot(disp: bytes, first: int, width: int) -> bool:
    """One of the 64 TLS slots of the TEB."""
    off = int.from_bytes(disp, "little") - first
    return len(disp) == 4 and 0 <= off < 64 * width and off % width == 0


def _barriers(disk: bytes, x86: bool) -> dict[int, bytes]:
    """{offset: code} of the write barriers in a section, each up to its own end."""
    pattern, align = (_BARRIER32, 1) if x86 else (_BARRIER64, 16)
    found = (m.start() for m in pattern.finditer(disk) if m.start() % align == 0)
    ends = ((s, _BARRIER_END.search(disk, s, s + MAX_BARRIER)) for s in itertools.islice(found, MAX_BARRIERS))
    return {s: disk[s:end.end()] for s, end in ends if end}


def _where(proc: Process, addr: int | None) -> tuple[str, bool]:
    """('ntdll.dll+0x1234' or 'private RX memory at 0x...', is_unbacked)"""
    if addr is None:
        return "an address it could not read", False
    m = proc.module_at(addr)
    if m:
        return f"{m.name}+{addr - m.base:#x}", False
    r = proc.region_at(addr)
    if r:
        return f"{'private' if r.type == MEM_PRIVATE else 'mapped'} {prot_name(r.protect)} memory at {addr:#x}", True
    return f"unmapped address {addr:#x}", True


def _norm(p: str | None) -> str:
    return ntpath.normcase(ntpath.normpath(p)) if p else ""


# the checks

def check_hollowing(proc: Process) -> list[Finding]:
    if not proc.image_base or not proc.path:                   # minimal processes (Registry, MemCompression) have no PEB image
        return []
    r = proc.region_at(proc.image_base)
    if r is None:
        return [Finding("hollowed", "critical", "The process's main image is gone from memory",
                        f"the PEB points to {proc.image_base:#x}, where nothing is mapped", proc.image_base,
                        technique="T1055.012", evidence={"peb_image_base": f"{proc.image_base:#x}", "mapped": None})]
    if r.type != MEM_IMAGE:
        return [Finding("hollowed", "critical", "Process hollowing: the main image is private memory",
                        f"{proc.name} was started from {proc.path}, but the image its PEB points to at "
                        f"{proc.image_base:#x} is {prot_name(r.protect)} private memory, not a mapped file",
                        proc.image_base, r.size, proc.read(proc.image_base, 64), "T1055.012",
                        {"peb_image_base": f"{proc.image_base:#x}", "mapped": f"{prot_name(r.protect)} private memory",
                         "started_from": proc.path})]
    if r.mapped_path and _norm(r.mapped_path) != _norm(proc.path) and ntpath.basename(_norm(r.mapped_path)) != ntpath.basename(_norm(proc.path)):
        return [Finding("hollowed", "critical", "Process hollowing: the main image is a different file",
                        f"started as {proc.path}, but the image in memory is mapped from {r.mapped_path}",
                        proc.image_base, technique="T1055.012",
                        evidence={"peb_image_base": f"{proc.image_base:#x}", "mapped": r.mapped_path, "started_from": proc.path})]
    return []


def check_private_code(proc: Process, jit: str, trampolines: dict[int, str] | None = None) -> list[Finding]:
    trampolines = trampolines or {}
    findings: list[Finding] = []
    explained = 0
    starts: dict[int, list[int]] = {}
    for t in proc.threads:
        r = proc.region_at(t.start)
        if r is not None and r.type != MEM_IMAGE:
            starts.setdefault(r.alloc_base, []).append(t.tid)
        elif r is None and proc.regions:
            starts.setdefault(t.start, []).append(t.tid)
    rest: list[Region] = []
    for base, regs in sorted(_allocations(proc).items()):
        exec_regs = [r for r in regs if r.executable]
        if not exec_regs and base not in starts:
            continue
        head = proc.read(base, 0x1000) if exec_regs else b""
        size = sum(r.size for r in regs)
        prots = "/".join(sorted({prot_name(r.protect) for r in exec_regs})) or prot_name(regs[0].protect)
        kind = "private" if regs[0].type == MEM_PRIVATE else "mapped"
        where = {"allocation": f"{base:#x}", "size": size, "type": kind, "protect": prots,
                 "alloc_protect": prot_name(regs[0].alloc_protect)}
        hit = False
        if exec_regs and (pelib.looks_like_pe(head) or pelib.headerless_pe(head)):
            wiped = not pelib.looks_like_pe(head)
            findings.append(Finding("pe-in-memory", "critical",
                                    "A DLL or EXE mapped by hand into memory" + (" (its MZ header wiped)" if wiped else ""),
                                    f"{size:,} bytes of {kind} {prots} memory at {base:#x} hold a PE image that no file "
                                    f"on disk stands behind: reflective DLL injection or manual mapping",
                                    base, size, head[:64], "T1620",
                                    {**where, "pe_header": "PE signature, MZ wiped" if wiped else "MZ and PE signature"}))
            hit = True
        longest = max(len(stub) for stub, _ in STUBS)
        for r in exec_regs:
            first = head[r.base - base:r.base - base + longest] if r.base - base < len(head) else proc.read(r.base, longest)
            for stub, what in STUBS:
                if first.startswith(stub):
                    findings.append(Finding("shellcode", "critical", "Executable memory starts like known shellcode",
                                            f"{what}, in {kind} {prot_name(r.protect)} memory at {r.base:#x}",
                                            r.base, r.size, proc.read(r.base, 64), "T1055",
                                            {**where, "region": f"{r.base:#x}", "starts_with": stub.hex()}))
                    hit = True
        if base in starts:
            tids = starts[base]
            # never lowered for a JIT engine: runtimes start their threads in their own modules (none started
            # elsewhere in powershell 5.1, coreclr 8 or node, 3 runs each, s1-security phase 5)
            findings.append(Finding("thread-start", "critical",
                                    f"{len(tids)} thread{'s' if len(tids) > 1 else ''} started in memory no file stands behind",
                                    f"thread{'s' if len(tids) > 1 else ''} {', '.join(map(str, tids[:8]))} began in {kind} "
                                    f"{prots} memory at {base:#x} ({size:,} bytes): code injected and started with "
                                    f"CreateRemoteThread or a similar call" + (" (this process also runs a JIT engine)" if jit else ""),
                                    base, size, proc.read(base, 64), "T1055",
                                    {**where, "threads": tids, **({"jit_engine": f"JIT engine: {jit}", "not_lowered":
                                     "a runtime starts its threads in its own modules, not in memory no file stands behind"}
                                                                  if jit else {})}))
            hit = True
        if not hit and exec_regs:
            if base in trampolines:
                explained += 1
            else:
                rest.extend(exec_regs)
    if rest:
        rwx = [r for r in rest if r.protect & WRITABLE_EXEC]
        mapped = [r for r in rest if r.type == MEM_MAPPED]
        total = sum(r.size for r in rest)
        trusted = jit and not jit.endswith(UNVERIFIED)          # a JIT name at no install location lowers nothing here
        # q5-qa H1: an injector can make any installed program load a runtime DLL, so trust is not lowered below
        # medium until the memory's shape is verified (shortcut: floor for all of it, until the runtime-shape unit)
        sev = "medium" if trusted or rwx or mapped else "low"
        what = f"{len(rest)} region{'s' if len(rest) > 1 else ''} ({total:,} bytes)"
        if rwx:
            what += f", {len(rwx)} of them writable and executable"
        first = rest[0]
        findings.append(Finding("unbacked-exec", sev, "Executable memory with no file behind it",
                                f"{what}. " + ("Expected here: this process runs a JIT engine (JavaScript, .NET or Java)."
                                               if trusted else "Normal for JIT engines; in other programs it is where injected code lives."),
                                first.base, total, proc.read(first.base, 32),
                                evidence={"regions": len(rest), "writable": len(rwx), "mapped": len(mapped),
                                          **({"lowered_by" if trusted else "jit_engine": f"JIT engine: {jit}"} if jit else {}),
                                          **({"uncertain": RUNTIME_FLOOR} if trusted else {})}))
    return findings


_BLOCK = 4096


def _diff_runs(a: bytes, b: bytes, skip: list[tuple[int, int]], offset: int) -> list[tuple[int, int]]:
    """[(start, end)] where a and b differ, outside the skip ranges (offsets relative to the section)."""
    runs: list[tuple[int, int]] = []
    i, n = 0, min(len(a), len(b))
    while i < n:
        if a[i] == b[i]:
            # equal stretches are skipped a block at a time: a module's code is mostly unchanged
            while i + _BLOCK <= n and a[i:i + _BLOCK] == b[i:i + _BLOCK]:
                i += _BLOCK
            while i < n and a[i] == b[i]:
                i += 1
            if i >= n:
                break
        if not any(lo <= offset + i < hi for lo, hi in skip):
            j = i
            while j < n and (a[j] != b[j] or (j + 1 < n and a[j + 1] != b[j + 1])):
                j += 1
            if runs and i - runs[-1][1] < 8:
                runs[-1] = (runs[-1][0], j)
            else:
                runs.append((i, j))
            i = j
        i += 1
    return runs


def resolve(proc: Process, addr: int | None) -> tuple[int | None, list[int]]:
    """Follow a hook through trampolines (jumps in private memory) to where the code really goes."""
    chain: list[int] = []
    cur = addr
    for _ in range(4):
        if cur is None or proc.module_at(cur) or proc.region_at(cur) is None:
            break
        nxt = jump_target(proc.read(cur, 16), cur, proc.read, not proc.wow64)
        if nxt is None or nxt == cur:
            break
        chain.append(cur)
        cur = nxt
    return cur, chain


@dataclass
class _Hook:
    module: Module
    label: str            # "DrawTextW" or "+0x1a2b0"
    addr: int
    size: int
    dest: int | None
    hops: int


def _pointer(proc: Process, addr: int, size: int) -> int | None:
    """If a changed run is a pointer (aligned, pointing at mapped memory), where it points."""
    width = 4 if proc.wow64 else 8
    base = addr - addr % width
    if addr + size > base + 2 * width:
        return None
    raw = proc.read(base, width)
    val = int.from_bytes(raw, "little") if len(raw) == width else 0
    return val if val and proc.region_at(val) is not None else None


def check_modules(proc: Process, ctx: Context, jit: str, trampolines: dict[int, str] | None = None,
                  marked: dict[int, str] | None = None, sandboxed: dict[int, str] | None = None) -> list[Finding]:
    """`marked`: suspicious(proc) and the allocations import slots lead into; a hook into one of those allocations is
    never lowered as Chromium's sandbox. `sandboxed` receives the destinations of the hooks that were (base -> why)."""
    trampolines = {} if trampolines is None else trampolines
    marked = suspicious(proc) if marked is None else marked
    findings: list[Finding] = []
    hooks: list[_Hook] = []
    patched: dict[str, list[tuple[Module, str, int, int]]] = {}
    selfpatch: dict[str, int] = {}
    main = _norm(proc.path)
    for m in proc.modules:
        region = proc.region_at(m.base)
        if region and region.mapped_path and not region.file_exists:
            findings.append(Finding("phantom-module", "high", "Code mapped from a file that no longer exists",
                                    f"{m.path} is mapped at {m.base:#x} but the file is gone from disk "
                                    f"(process doppelganging, phantom DLL hollowing, or a deleted dropper)",
                                    m.base, m.size, technique="T1055.013", evidence={"module": m.path}))
            continue
        pe = ctx.pe(m.path) if m.path and m.path != "?" else None
        if pe is None:
            continue
        # the file's section sizes are only claims: what is compared never goes past the mapped module
        code = [(s, m.base + s.rva, min(s.vsize or s.raw_size, m.size - s.rva)) for s in pe.sections
                if s.executable and s.rva < m.size]
        dirty = [(s, start, size, pages) for s, start, size in code if (pages := proc.private_code_pages(start, size))]
        if not dirty:
            continue
        lpath = m.path.lower()
        # a 64-bit process maps an IL-only PE32 (a .NET assembly) without applying its x86 relocations: its x86
        # code never runs there, so its expected bytes are the file's, at whatever base (S1c, measured)
        load = pe.image_base if not pe.is64 and not proc.wow64 and _il_only(proc, m, pe) else m.base
        if lpath not in ctx.tables or any((lpath, load, s.rva) not in ctx.images for s, *_ in dirty):
            end = max([pe.size_of_headers, *(s.raw_ptr + s.raw_size for s in pe.sections)])
            full = ctx.image(m.path, end) if end <= MAX_IMAGE_FILE else None
            if full is None:
                if end > MAX_IMAGE_FILE:
                    proc.limits.append(f"{m.name}: changed code not compared, its file is {end >> 20} MB "
                                       f"(more than {MAX_IMAGE_FILE >> 20} MB)")
                continue
            exp = full.exports()
            ctx.tables[lpath] = (full.iat_ranges(), sorted(exp), exp)
            for s, start, size, _ in dirty:
                if (lpath, load, s.rva) not in ctx.images:
                    ctx.images[(lpath, load, s.rva)] = full.section_image(s, load, size)
        skip, export_rvas, exports = ctx.tables[lpath]
        name = m.name.lower()
        installed = name in SELF_PATCHING and _installed(proc, m.path)
        for s, start, size, pages in dirty:
            expected = ctx.images[(lpath, load, s.rva)]
            own = installed and name in MEASURED_RUNTIMES
            if own and (lpath, load, s.rva) not in ctx.barriers:
                ctx.barriers[(lpath, load, s.rva)] = _barriers(expected, proc.wow64)
            for page in pages:
                off = page - start
                lo, hi = max(0, off), min(size, off + 0x1000)
                if hi <= lo:
                    continue
                live = proc.read(start + lo, hi - lo)
                for a, b in _diff_runs(live, expected[lo:hi], skip, s.rva + lo):
                    # a runtime's own change only at its install location, and only when the bytes show it is one
                    if own and _runtime_patch(proc, start, expected, ctx.barriers[(lpath, load, s.rva)], lo + a, lo + b):
                        selfpatch[m.path] = selfpatch.get(m.path, 0) + (b - a)
                        continue
                    rva = s.rva + lo + a
                    i = bisect.bisect_right(export_rvas, rva) - 1
                    fn = (export_rvas[i], exports[export_rvas[i]]) if i >= 0 and rva < export_rvas[i] + 16 else None
                    at = m.base + (fn[0] if fn else rva)
                    target = jump_target(proc.read(at, 16), at, proc.read, not proc.wow64)
                    if target is None and fn:                        # the jump can sit a few bytes in (after mov eax, n)
                        code = proc.read(at, 24)
                        for o in range(1, 12):
                            target = jump_target(code[o:], at + o, proc.read, not proc.wow64)
                            if target is not None and proc.region_at(target) is not None:
                                break
                            target = None
                    if target is None and not fn:                    # a table of function pointers rewritten
                        width = 4 if proc.wow64 else 8
                        site = start + lo + a
                        if site + (b - a) <= site - site % width + 2 * width:   # maybe a pointer slot, not code
                            target = _pointer(proc, site, b - a)
                            slot = site - site % width - start - lo
                            was = int.from_bytes(expected[lo + slot:lo + slot + width], "little") if slot >= 0 else -1
                            if target is not None:
                                if proc.region_at(target).executable:
                                    at = site
                                elif name in MEASURED_RUNTIMES:
                                    target = None                    # these keep none there: code that reads as one
                                else:
                                    continue                         # a data pointer written into the section
                            elif 0 <= was < pe.size_of_image and name not in MEASURED_RUNTIMES:
                                continue                             # an offset table filled in at run time: data
                    dest, chain = resolve(proc, target)
                    # not a hook by a DLL: the runtime's code sent elsewhere in itself, also by way of private memory
                    inside = name in SELF_PATCHING and dest is not None and m.base <= dest < m.base + m.size
                    if fn or chain or target is not None and not inside:
                        owner = proc.module_at(dest) if dest is not None else None
                        # the private memory a hook passes through or lands in is reported with the hook
                        for hop in chain + ([] if owner or dest is None else [dest]):
                            r = proc.region_at(hop)
                            if r is not None:
                                trampolines[r.alloc_base] = owner.path if owner and not inside else ""
                        hooks.append(_Hook(m, fn[1] if fn else f"+{rva:#x}", at, b - a, None if inside else dest, len(chain)))
                    else:
                        patched.setdefault(m.path, []).append((m, s.name, start + lo + a, b - a))
    # hooks, grouped by where they lead
    groups: dict[str, list[_Hook]] = {}
    for h in hooks:
        if h.dest is None:
            key = "?"
        else:
            dm = proc.module_at(h.dest)
            key = dm.path if dm else f"@{(proc.region_at(h.dest).alloc_base if proc.region_at(h.dest) else h.dest):#x}"
        groups.setdefault(key, []).append(h)
    for key, hs in groups.items():
        names = ", ".join(f"{h.module.name}!{h.label}" for h in hs[:6]) + (f" and {len(hs) - 6} more" if len(hs) > 6 else "")
        n = f"{len(hs)} function{'s' if len(hs) > 1 else ''}"
        ev = {"functions": [f"{h.module.name}!{h.label}" for h in hs[:64]], "count": len(hs),
              "destination": "unknown" if key == "?" else key[1:] if key.startswith("@") else key,
              "trampolines": max(h.hops for h in hs)}
        if key == "?":
            findings.append(Finding("inline-hook", "high", f"{n} rewritten in memory", f"{names}: their first bytes changed",
                                    hs[0].addr, sum(h.size for h in hs), proc.read(hs[0].addr, 16), "T1562", ev))
        elif key.startswith("@") and (why := _chromium_sandbox(proc, hs)) and int(key[1:], 16) not in marked:
            # low, not info: malware hiding behind the same pattern still shows up in a normal scan; medium when
            # nothing but a name or two files says this is Chromium
            if sandboxed is not None:
                sandboxed[int(key[1:], 16)] = why
            findings.append(Finding("inline-hook", "medium" if why.endswith(CHROMIUM_UNVERIFIED) else "low",
                                    f"{n} redirected by Chromium's sandbox",
                                    f"{names} jump to private memory at {key[1:]}: the sandbox broker routes these "
                                    "ntdll calls through its policy checks in every sandboxed Chromium/Electron child "
                                    "(expected)", hs[0].addr, sum(h.size for h in hs), proc.read(hs[0].addr, 16), "T1055",
                                    {**ev, "lowered_by": "only ntdll functions Chromium's sandbox intercepts, in a Chromium "
                                                         f"process: {why}"}))
        elif key.startswith("@"):
            if why := _chromium_sandbox(proc, hs):              # the sandbox's stubs, but its destination is marked
                ev["not_lowered"] = f"{marked[int(key[1:], 16)]} (Chromium: {why})"
            findings.append(Finding("inline-hook", "critical", f"{n} hooked into memory no file stands behind",
                                    f"{names} now jump to private memory at {key[1:]}: injected code runs before the real function",
                                    hs[0].addr, sum(h.size for h in hs), proc.read(hs[0].addr, 16), "T1055", ev))
        else:
            own = _norm(key) == main
            findings.append(Finding("inline-hook", "low" if own else "medium",
                                    f"{n} hooked by {ntpath.basename(key)}",
                                    f"{names} now jump into {key}" + (" (the program hooks itself)" if own else
                                    ": usually a security product, an overlay or a customisation tool; malware does it to hide"),
                                    hs[0].addr, sum(h.size for h in hs), proc.read(hs[0].addr, 16), "T1056.004",
                                    {**ev, "lowered_by": "the hooks lead into the program's own image" if own else
                                     "the hooks lead into a DLL mapped from a file"}))
    for path, n in selfpatch.items():
        findings.append(Finding("modified-code", "info", f"{ntpath.basename(path)} patched its own code",
                                f"{n:,} bytes differ from disk: this runtime rewrites parts of itself while it runs (expected)",
                                evidence={"module": path, "bytes": n, "lowered_by": "every one of these bytes is a change this "
                                          "runtime makes: its GC write barriers and thread-slot reads"}))
    for path, ps in patched.items():
        m = ps[0][0]
        total = sum(p[3] for p in ps)
        size = sum(s.vsize for s in (ctx.pe(path).sections if ctx.pe(path) else []) if s.executable) or 1
        stomped = total > 4096 or (total >= 512 and total / size > 0.05)
        ev = {"module": path, "bytes": total, "places": len(ps), "code_size": size}
        sev = "critical" if stomped else "high"
        if m.name.lower() in SELF_PATCHING and _installed(proc, path):
            if m.name.lower() in MEASURED_RUNTIMES:
                ev["not_lowered"] = "not one of the changes this runtime is known to make to its own code"
            elif not stomped:
                sev = "medium"
                ev.update(lowered_by="a runtime that patches its own code, at its install location",
                          uncertain="which changes this runtime makes itself was not measured: this may be one or a patch")
        findings.append(Finding("modified-code", sev,
                                f"{m.name} was overwritten in memory (module stomping)" if stomped else f"Code of {m.name} was changed in memory",
                                f"{total:,} bytes in {len(ps)} place{'s' if len(ps) > 1 else ''} differ from {path} on disk"
                                + (" (the program's own image)" if _norm(path) == main else ""),
                                ps[0][2], total, proc.read(ps[0][2], 32), "T1055" if stomped else "T1562",
                                 ev))
    return findings


def check_imports(proc: Process, ctx: Context, trampolines: dict[int, str]) -> list[Finding]:
    """Import address tables whose entries lead into private memory instead of a DLL."""
    findings = []
    width = 4 if proc.wow64 else 8
    for m in proc.modules:
        pe = ctx.pe(m.path) if m.path and m.path != "?" else None
        if pe is None or len(pe.dirs) <= 12 or not pe.dirs[12][1]:
            continue
        rva, size = pe.dirs[12]
        raw = proc.read(m.base + rva, min(size, 0x10000))
        bad: dict[int, tuple[Region, list[int]]] = {}
        led: dict[str, list[int]] = {}
        for k in range(0, len(raw) - width + 1, width):
            val = int.from_bytes(raw[k:k + width], "little")
            if not val or proc.module_at(val):
                continue
            r = proc.region_at(val)
            if r is not None and r.executable and r.type != MEM_IMAGE:
                dest, _ = resolve(proc, val)
                owner = proc.module_at(dest) if dest is not None else None
                if owner:                                            # a stub that forwards into a real DLL
                    led.setdefault(owner.path, []).append(m.base + rva + k)
                    trampolines[r.alloc_base] = owner.path
                else:
                    bad.setdefault(r.alloc_base, (r, []))[1].append(m.base + rva + k)
                    trampolines[r.alloc_base] = ""
        for base, (r, slots) in bad.items():
            # r, not the allocation's first page: that page may be reserved and never committed
            findings.append(Finding("iat-hook", "critical", f"{len(slots)} import{'s' if len(slots) > 1 else ''} of {m.name} redirected into private memory",
                                    f"entries of {m.name}'s import table now point into {prot_name(r.protect)} memory "
                                    f"at {base:#x} instead of the DLLs it imports: calls go through injected code first",
                                    slots[0], len(slots) * width, proc.read(base, 32), "T1055",
                                    {"slots": [f"{a:#x}" for a in slots[:64]], "count": len(slots), "destination": f"{base:#x}"}))
        for path, slots in led.items():
            findings.append(Finding("iat-hook", "medium", f"{len(slots)} import{'s' if len(slots) > 1 else ''} of {m.name} redirected to {ntpath.basename(path)}",
                                    f"entries of {m.name}'s import table go through a stub into {path}",
                                    slots[0], len(slots) * width, technique="T1056.004",
                                    evidence={"slots": [f"{a:#x}" for a in slots[:64]], "count": len(slots), "destination": path,
                                              "lowered_by": "the stub leads into a DLL mapped from a file"}))
    return findings


MAX_STACK = 1 << 20               # one thread's committed stack
MAX_STACKS = 16 << 20             # all threads of a process; on a desktop PC no process needed more than 4.9 MB
MAX_CALL_READS = 4096             # candidates checked for a call before them; on the same PC no process needed more than 224


def call_before(prefix: bytes) -> bool:
    """Do the 7 bytes before a return address end with a call instruction?"""
    if len(prefix) < 7:
        return False
    p = prefix
    return (p[-5] == 0xE8                                                   # call rel32
            or p[-6:-4] == b"\xff\x15"                                       # call [rip+disp32]
            or (p[-2] == 0xFF and 0xD0 <= p[-1] <= 0xD7)                    # call reg
            or (p[-3] in (0x41, 0x48, 0x49) and p[-2] == 0xFF and 0xD0 <= p[-1] <= 0xD7)
            or (p[-3] == 0xFF and 0x50 <= p[-2] <= 0x57)                    # call [reg+disp8]
            or (p[-6] == 0xFF and 0x90 <= p[-5] <= 0x97))                   # call [reg+disp32]


def check_stacks(proc: Process, jit: str, marked: dict[int, str] | None = None,
                 sandboxed: dict[int, str] | None = None) -> list[Finding]:
    """Walk each thread's stack for return addresses into private memory. A sleeping implant can start its
    threads inside a real DLL and hide its code while it waits, but the way back into that code has to stay
    on the stack. Read-only: the stack is read from the TEB's bounds, no thread is suspended. `marked`:
    allocations (base -> why) that a JIT engine in the process does not explain, so nothing there is lowered.
    `sandboxed`: allocations a hook lowered as Chromium's sandbox leads into (base -> why), graded as that hook is."""
    marked, sandboxed = marked or {}, {b: w for b, w in (sandboxed or {}).items() if b not in (marked or {})}
    if proc.wow64:
        return []                                       # shortcut: 32-bit stacks not walked, add if WOW64 matters
    hits: dict[int, dict] = {}
    called: dict[int, bool] = {}                        # return address -> a call precedes it, for all threads
    stacks: set[tuple[int, int]] = set()
    budget, unchecked = MAX_STACKS, 0
    for i, t in enumerate(proc.threads):
        if not t.teb:
            continue
        tib = proc.read(t.teb, 0x18)
        if len(tib) < 0x18:
            continue
        top, limit = struct.unpack_from("<QQ", tib, 8)
        if not 0 < limit < top or top - limit > MAX_STACK or (limit, top) in stacks:
            continue
        if top - limit > budget:
            proc.limits.append(f"stacks of {len(proc.threads) - i} threads not read: "
                               f"{MAX_STACKS >> 20} MB of stacks already read in this process")
            break
        budget -= top - limit
        stacks.add((limit, top))
        stack = proc.read(limit, top - limit)
        for (v,) in dict.fromkeys(struct.iter_unpack("<Q", stack[:len(stack) & ~7])):
            if v < 0x10000:
                continue
            r = proc.region_at(v)
            if r is None or r.type == MEM_IMAGE or v in (r.base, r.alloc_base):
                continue                                # a return address always follows a call, never starts a block
            if not (r.executable or r.alloc_protect & EXECUTABLE):
                continue                                # a pointer to data, not a way back into code
            if r.executable:
                if v not in called:
                    if len(called) == MAX_CALL_READS:
                        unchecked += 1
                        continue
                    called[v] = call_before(proc.read(v - 7, 7))
                if not called[v]:
                    continue
            h = hits.setdefault(r.alloc_base, {"tids": [], "ret": v, "masked": False, "region": r})
            if t.tid not in h["tids"]:
                h["tids"].append(t.tid)
            if not r.executable and (v % 8 or not h["masked"] or h["ret"] % 8 == 0):   # an unaligned one says more
                h["masked"], h["ret"], h["region"] = True, v, r
    if unchecked:
        proc.limits.append(f"{unchecked:,} stack values into executable memory not checked for a call: "
                           f"{MAX_CALL_READS:,} already were")
    findings = []
    # a JIT name at no install location: neither ignored nor trusted; a trusted one no lower either (q5-qa H1: an
    # injected runtime DLL makes any installed program trusted), until the memory's shape is verified
    by_name = "medium"
    for base, h in sorted(hits.items()):
        r, tids, n = h["region"], h["tids"], len(h["tids"])
        who = f"thread{'s' if n > 1 else ''} {', '.join(map(str, tids[:8]))}"
        ev = {"threads": tids, "return_address": f"{h['ret']:#x}", "after_call": not h["masked"],
              "protect": prot_name(r.protect), "alloc_protect": prot_name(r.alloc_protect)}
        level = ""
        if jit and base in sandboxed:
            # the broker's thunks, not a JIT heap: the V8-heap reason does not apply, the hook's own level does
            ev.update(lowered_by=f"the allocation a hook lowered as Chromium's sandbox leads into: {sandboxed[base]}",
                      not_measured="returns into the sandbox broker's memory were not measured on real Chrome children")
            level = "medium" if sandboxed[base].endswith(CHROMIUM_UNVERIFIED) else "low"
        elif jit and base in marked:
            ev.update(jit_engine=f"JIT engine: {jit}", not_lowered=marked[base])
        elif jit:
            ev["lowered_by"] = f"JIT engine: {jit}"
        lowered = "lowered_by" in ev
        if lowered and not level and not jit.endswith(UNVERIFIED):
            ev["uncertain"] = RUNTIME_FLOOR
        if lowered and h["masked"] and h["ret"] % 8 == 0:
            ev["aligned"] = ALIGNED
        if h["masked"]:
            findings.append(Finding(
                "stack-return", "critical" if not lowered else level or by_name or "low", "Sleeping code hidden as non-executable memory",
                f"{who} will return to {h['ret']:#x}, in private {prot_name(r.protect)} memory that was allocated "
                f"{prot_name(r.alloc_protect)}: the code was made non-executable while it waits, the way sleep-masking "
                f"implants (Ekko, Foliage, Cobalt Strike sleep mask) hide from memory scanners",
                h["ret"], r.size, proc.read(r.base, 32), "T1055", ev))
        else:
            findings.append(Finding(
                "stack-return", "critical" if not lowered else level or by_name or "info",
                f"{n} thread{'s' if n > 1 else ''} running " + ("JIT-compiled code" if lowered and not by_name
                                                                 else "code no file stands behind"),
                f"{who} will return to {h['ret']:#x}, right after a call instruction in private "
                f"{prot_name(r.protect)} memory: " + ("expected, this process runs a JIT engine (JavaScript, .NET or Java)"
                                                     if lowered and not by_name else "injected code is on the call stack even though the "
                                                     "thread started inside a real module"),
                h["ret"], r.size, proc.read(h["ret"] - 16, 32), "T1055", ev))
    return findings


def analyze(proc: Process, ctx: Context | None = None) -> list[Finding]:
    ctx = ctx or Context()
    jit = is_jit_host(proc)
    trampolines: dict[int, str] = {}
    marked = suspicious(proc)
    imports = check_imports(proc, ctx, trampolines)
    # an allocation an import slot leads into is not the sandbox broker's: no hook into it is lowered as one
    sandboxed: dict[int, str] = {}
    hooks = check_modules(proc, ctx, jit, trampolines, {**{b: "an import slot leads into this allocation"
                                                           for b, owner in trampolines.items() if not owner}, **marked},
                          sandboxed)
    findings = check_hollowing(proc) + check_private_code(proc, jit, trampolines) + hooks + imports
    # a thread that started there, or a hook's trampoline that leads into a DLL, is reported once already
    reported = {f.address for f in findings if f.rule == "thread-start"} | {b for b, owner in trampolines.items() if owner}
    # what a hook or an import slot passes through or lands in is not the JIT engine's either, except the memory of
    # hooks lowered as Chromium's sandbox: that is the broker's, and a return into it keeps the JIT host's level
    held = {**{b: f"a hook leads through this allocation into {owner}" if owner else
               "a hook or an import slot leads into this allocation" for b, owner in trampolines.items()
               if b not in sandboxed}, **marked}
    for f in check_stacks(proc, jit, held, sandboxed):
        r = proc.region_at(f.address)
        if f.severity == "info" or r is None or r.alloc_base not in reported or "non-executable" in f.title:
            findings.append(f)
    from .model import RANK
    return sorted(findings, key=lambda f: (RANK[f.severity], f.address or 0))
