# ghost-hunter

**Find code injected into running Windows processes.** ghost-hunter looks for reflectively loaded DLLs, shellcode threads, hollowed processes, inline and import-table hooks, stomped modules, and implants sleeping with their code encrypted (sleep masking). It reads each process from the outside and never writes to one. It needs nothing but Python's standard library.

[![ci](https://github.com/njuj/ghost-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/njuj/ghost-hunter/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-00e5ff?labelColor=0b0f17)
![deps](https://img.shields.io/badge/dependencies-0-00e5ff?labelColor=0b0f17)
![os](https://img.shields.io/badge/os-Windows-00e5ff?labelColor=0b0f17)
![license](https://img.shields.io/badge/license-MIT-00e5ff?labelColor=0b0f17)

<p align="center"><img src="docs/banner.svg" width="100%" alt="ghost-hunter: how it works"/></p>

<p align="center"><img src="docs/demo.svg" width="100%" alt="ghost-hunter running in a terminal"/></p>

Malware likes to live inside someone else's process. Once it is there it has no file of its own, and its code runs under the name of `explorer.exe` or `svchost.exe`. EDR products look for that. ghost-hunter does the same in about 1,400 readable lines, and it explains every finding in plain words.

```text
$ ghost-hunter --pid 14120 --pid 11968 --pid 12768 --pid 20704

 ghost-hunter v0.2.0  ·  4 processes  ·  0.4s

 python.exe  pid 14120
   CRITICAL 1 thread started in memory no file stands behind  0x21052f30000  T1055
            └ thread 8224 began in private RX memory at 0x21052f30000 (4,096 bytes): code injected and
              started with CreateRemoteThread or a similar call
              c3 c3 c3 c3 c3 c3 c3 c3 c3 c3 c3 c3 c3 c3 c3 c3

 python.exe  pid 11968
   CRITICAL 1 function hooked into memory no file stands behind  0x7ffb4010f980  T1055
            └ kernel32.dll!Beep now jump to private memory at 0x21dd7880000: injected code runs before
              the real function
              ff 25 00 00 00 00 00 00 88 d7 1d 02 00 00 e8 21

 python.exe  pid 12768
   CRITICAL 1 thread running code no file stands behind  0x22e42370017  T1055
            └ thread 6360 will return to 0x22e42370017, right after a call instruction in private RX
              memory: injected code is on the call stack even though the thread started inside a real
              module
              ff ff 31 d2 48 b8 30 71 11 40 fb 7f 00 00 ff d0

 python.exe  pid 20704
   CRITICAL Sleeping code hidden as non-executable memory  0x17662940017  T1055
            └ thread 4084 will return to 0x17662940017, in private RW memory that was allocated RWX:
              the code was made non-executable while it waits, the way sleep-masking implants (Ekko,
              Foliage, Cobalt Strike sleep mask) hide from memory scanners
              12 d9 b6 72 e3 a5 a5 a5 a5 6b 88 12 e2 6a 2b 4b

 4 critical
```

*(These four processes are the test suite's harmless targets. Each one plants a single injection-shaped artefact in itself. The last two are sleeping implants: one runs from private memory, the other has encrypted its code and made it non-executable while it sleeps. See [Testing](#testing).)*

## Run it

```bash
pip install git+https://github.com/njuj/ghost-hunter
ghost-hunter                       # every process you can open
ghost-hunter --name explorer.exe   # or by name / --pid
ghost-hunter --dump out/           # also save suspicious regions (feed them to a static scanner)
ghost-hunter --json                # for scripts and SIEMs
```

Run it from an elevated prompt to include other users' and system processes. Protected processes (PPL, such as antivirus engines) cannot be opened from user mode by anyone. Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` it could not run (also an internal error: its traceback is printed escaped to stderr, never exit `1`).

With `--json`, every finding carries `evidence`: the facts it rests on (the allocation, its protections, the threads, the hooked functions and where they lead) and, when the severity was lowered, `lowered_by` with the reason (`JIT engine: clrjit.dll is loaded`, `the hooks lead into a DLL mapped from a file`…). A process whose name alone made it a JIT host says so. Each process has `complete` and `limits`, listing anything a limit stopped it from examining; the text report prints those as `incomplete:` lines. The JSON is `schema_version` 2; every key of 0.2.0 is still there.

## What it checks

| rule | what the Windows loader would never do on its own | ATT&CK |
|---|---|---|
| `pe-in-memory` | a PE image in private memory, including one whose `MZ` was wiped to hide it | T1620 |
| `thread-start` | a thread whose start address is in memory with no file behind it | T1055 |
| `shellcode` | executable memory starting like a well-known API-hashing stager or reflective loader stub | T1055 |
| `hollowed` | the image the PEB points to is private memory, or a different file from the one the process started from | T1055.012 |
| `inline-hook` | an exported function rewritten into a jump (`jmp rel32`, `jmp [rip]`, `mov reg, imm; jmp reg`, `push; ret`), followed through trampolines to where it really lands | T1055 / T1056.004 |
| `iat-hook` | import-table entries pointing into private memory instead of the DLL they import | T1055 |
| `modified-code` | code pages that differ from the DLL on disk, relocations applied (none for an IL-only PE32 .NET assembly in a 64-bit process: the loader does not apply them there). It flags module stomping when kilobytes were overwritten | T1055 |
| `phantom-module` | an image mapped from a file that no longer exists (doppelgänging, phantom DLL hollowing) | T1055.013 |
| `stack-return` | a thread's stack returns into private code right after a `call`, even though the thread started inside a real DLL; or into memory allocated executable and now made non-executable while the thread waits (**sleep masking**: Ekko, Foliage, Cobalt Strike's sleep mask) | T1055 |
| `unbacked-exec` | the remaining executable memory with no file behind it. It is `medium` in JIT engines at their install location (see Limits: their memory's shape is not verified), `low` elsewhere, and `medium` when it is writable too | |

**How the code comparison works.** ghost-hunter asks Windows which code pages of each DLL are no longer shared with the file on disk (`QueryWorkingSetEx`). It then rebuilds only those pages from the file, with relocations applied at the real load address and the import table left out, and diffs them byte for byte. Clean modules cost one system call. Relocations are never mistaken for patches.

**How the stack check works.** A beacon can start its threads inside a real DLL and encrypt its own code while it sleeps, so the start address and the memory both look clean. But a sleeping thread has to come back to its code, so the return address is still on its stack. ghost-hunter reads each thread's stack between the bounds in its TEB (no thread is suspended, nothing is written), and keeps only values that point into private memory **and** are either preceded by a `call` instruction, or land in memory that was allocated executable but is not executable now. Heap pointers and data never match both.

**Attribution keeps the noise down.** A hook that jumps through a trampoline into another DLL is reported as *"38 functions hooked by translucent-windows.dll"*, not as 38 alarms. Something that appears in many processes, like an overlay or a theming tool, is shown once under *across many processes*. The changes the .NET runtimes make to their own code, JIT engines (V8, Chakra, .NET, Java), and data pointers written into code sections are all recognised.

## On a real machine

I ran it on my everyday Windows 11 PC, without administrator rights. It opened 81 processes in about 13 seconds:

- **1 critical:** `asus_framework.exe`. ASUS's Armoury framework rewrites 7 `ntdll` functions (`NtOpenProcess`, `NtMapViewOfSection`…) into jumps to private memory. That is legitimate software doing exactly what malware does. ghost-hunter cannot judge intent; it shows you where to look.
- **Medium, attributed:** Windhawk theme mods hooking 38 functions in nearly every process, RivaTuner's overlay hooking `dxgi.dll`, and Discord's voice module hooking thread APIs.
- **Low:** Chrome, Discord and Claude (all Chromium) hooking their own `ntdll`. That is Chromium's sandbox. (Measured before the install-location check: per-user installs such as Discord now show `medium`, see Limits.)

On a clean machine, as administrator, the picture is quiet. CI scans every process on GitHub's Windows runner: 130 processes in 16 seconds, **0 critical, 0 high, 0 medium** (7 low and 14 info, all JIT and runtime memory). That was before the stack check: with 0.2.0 the same scan gave 172 `medium` "sleeping code" findings, all in the runner's own two .NET processes. .NET keeps data in pages it reserved as executable, and pointers to that data were taken for return addresses. In 0.3.0 a JIT host's pointer-aligned values were not taken as return addresses into such memory. That also hid sleep-masked code, so they are reported again, as one `medium` per block of memory that says the value may be a pointer (see Limits).

The stack check was tested the same way: 107 processes on the same PC gave **0 critical, 0 high, 0 medium**. It reported 22 `info` findings, all in JIT engines (Chrome, Discord, Obsidian, PowerShell), where returning into generated code is normal. That was measured before JIT hosts had to be at their install location; per-user installs such as Discord and Obsidian now give `medium` there (see Limits).

The first version reported 1,324 criticals on my PC. Following the trampolines and grouping by destination is what turned that into one.

## Testing

```bash
python -m unittest discover -s tests -v
```

There are 116 tests:

- **On any OS:** the analysis runs on made-up process snapshots. This covers each check, plus the normal cases it must leave alone: relocated DLLs, threads starting in modules, JIT memory, data pointers in code sections, a program hooking itself, and heap pointers or call-less values on a stack.
- **Hostile input** ([`tests/test_hardening.py`](tests/test_hardening.py)): DLL files whose sizes, relocation and delay-import tables were forged, 1,500 seeded random damages to a DLL file (each must parse or fail as the analysis expects), threads whose stack bounds name one stack many times or far too much memory, an import slot into an allocation whose first page was never committed, escape sequences in export names, module paths and process names, a security product's hook that a thread is waiting inside, and pointers into a JIT engine's heaps. Each of these tests fails on 0.2.0, apart from four guards (handles are closed, no invisible characters in the source, masked code outside JIT hosts stays critical, the seeded random damage).
- **Paths a process names** ([`tests/test_paths.py`](tests/test_paths.py)): share, device, stream and relative paths, a drive letter mapped to a share and a folder linked to one are refused without a file call; a process on a share is analysed without opening its files; on Windows, a live snapshot whose mappings are made to look like a share opens none of them, lists them as not opened and reports no phantom module, while a module deleted while mapped still is one. Every file call is recorded and the made-up host is never contacted.
- **Live, on Windows** (in CI on GitHub's Windows runners): [`tests/target.py`](tests/target.py) starts a harmless Python process. It plants exactly one artefact in **itself**: a suspended thread on a `ret` instruction, a tiny PE in private memory, a `jmp` written over `Beep` (which it never calls), a rewritten import slot, or 12 KB of `int3` over a copy of `dbghelp.dll` that it maps without running. Two targets run a 32-byte stub that only calls `SleepEx(INFINITE)` from a normal Python thread; one of them then XORs the stub and makes it non-executable, the way a sleep-masking implant does. ghost-hunter must find exactly that, at the right address, and nothing serious in a clean process.

## Safety and limits

- **Read-only.** ghost-hunter never writes to, suspends, injects into or ends a process. It opens processes with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` and threads with `THREAD_QUERY_INFORMATION` (the thread's start address cannot be read with less), and closes every handle.
- **A hostile process controls what it is read from.** Its memory, its TEBs, its PEB and the names of its modules are its own to forge, and so is the file on disk behind a mapped image when it was written after mapping (process herpaderping). Every size, count and address read from them is bounded:

  | limit | value |
  |---|---|
  | one thread's stack | 1 MB, as before (larger stacks are skipped) |
  | all stacks of one process | 16 MB; the most a real process needed on my PC was 4.9 MB |
  | stack values checked for a `call` before them | 4,096 per process; the most a real process needed was 224 |
  | code compared per section | the mapped module's size, whatever the file says |
  | file read to compare changed code | up to the end of its last section, at most 512 MB (the largest mapped image on my PC was 365 MB); never an overlay |
  | delay-load descriptors | 1,024 per DLL |

  A stack range that several TEBs name is read once. A limit that is hit is listed for that process (`incomplete:` in the report, `limits` in the JSON). Return addresses into memory that was made non-executable need no `call` check, so decoys cannot use up the budget that finds a sleep-masked implant.
- **Files are opened only on a local disk.** The program path and the files behind a process's mappings come from that process, and opening a file on a share makes Windows send the scanning account's credentials to that server. Paths that are not on a local fixed, removable or optical drive (UNC paths, drive letters mapped to shares, device paths), or that pass through a link to one or a folder that cannot be checked, are not opened; those modules are not compared and are listed as `incomplete:`. A module deleted while mapped (NTFS moves it under `$Extend\$Deleted`) is still reported as `phantom-module`.
- **Memory.** Only the headers of each DLL are kept between processes. A file is read whole only when one of its code pages was changed, and then only the sections being compared are rebuilt. A whole-machine scan on my PC went from 6.7 GB to 127 MB.
- **One process cannot end the scan.** If its analysis fails, the error is listed for that process and the others are scanned. Processes that exit before they can be opened are counted (`exited` in the JSON); one that exits while it is read is marked incomplete.
- **Terminal safety.** Process names, module paths and export names are printed with control, bidi and line-separator characters escaped (`\x1b`, `\u202e`), so a name cannot move the cursor, add a line or reverse itself. `--dump` file names keep only letters, digits, `.`, `-` and `_` from the process name. `--dump` never overwrites a file: a copy with the same bytes is kept, a different file of that name is left alone and the block is listed as not saved. With `--json`, `dumps` lists each copy with its SHA-256, process, rule, address and the bytes actually read.
- **User mode only.** Kernel rootkits and anything hidden from `VirtualQueryEx` are out of reach.
- **Stack scanning, not unwinding.** Stacks are scanned for return addresses, not unwound frame by frame, so a spoofed call stack (return addresses forged to point into real DLLs) can get past it. Memory that a sleep mask allocates as non-executable and only flips to executable while running is caught only through the `call` before the return address, which encryption hides. 32-bit (WOW64) stacks are not walked yet.
- **Paged-out code pages are not compared.** `QueryWorkingSetEx` only reports resident pages, which in practice are the ones being executed.
- **Exception-handler and hardware-breakpoint hooks are not detected.** Neither are hooks that use instructions other than the common jump forms; those are still reported as modified code.
- **Only changed pages are compared.** Code pages still shared with the image section are taken as clean, so an image whose file was rewritten after it was mapped (herpaderping) is not detected, and changed pages are compared with that rewritten file.
- **JIT hosts are recognised, not proven.** A process counts as one when it loads a JIT engine, has V8's files next to it, or is named like one (`node.exe`, `java.exe`…). There are three levels:
  - **At its install location.** The JIT DLL's path, or for a host named like one the program's own path, is under `Windows\System32` or `SysWOW64` (direct children, plus `WindowsPowerShell\v1.0`), `Windows\Microsoft.NET\Framework*\v*` or `Program Files*`. It must be on the drive of the process's own `ntdll.dll`, with no `.` or `..` component and no other module at the same path. V8's files next to the program count only when the program itself passes the same check. A JIT or Chromium DLL at its install location counts only in a program that is at one too, or, for the .NET runtimes (`clr.dll`, `clrjit.dll`, `coreclr.dll`, `mscorwks.dll`), whose own image, or `<program name>.dll` in its folder (the assembly a .NET apphost maps), has a CLR header: data directory 14 inside the image leading to a COR20 header (cb 0x48, runtime version 2), read from memory. The CLR header is a heuristic signal, not proof that the program runs managed code: a program from a user folder regains full trust by mapping a CLR-header image named like itself from its folder, or by rewriting its own header in memory. Full trust for a program at an install location does not survive injection either: an injector that makes an installed program (notepad.exe, rundll32.exe) load a runtime DLL would get the JIT host's levels for its own memory (q5-qa H1). So until a unit verifies the memory's shape, a runtime-trusted process lowers unmarked private executable memory no further than `medium` (stack returns and unbacked-exec alike), with `uncertain` in the evidence; this floors real JIT memory at `medium` too, which costs noise, not detections. In practice a live `--all` scan shows a `medium` in almost every PowerShell, .NET and Chromium process (q5-qa). Future work: lower only allocations shaped like a runtime's heaps (reserved first, committed in parts; measured on PowerShell 5.1, .NET 8 and node), once that shape is shown to be hard for a loader to copy; reserving first and committing in parts is cheap, so it is not used to lower anything now. Any program can load a genuine runtime DLL without running code through it; such a program gets the by-name level below. Severities: executable memory and a stack return `medium`, with `uncertain` in the evidence (`info` and `info`/`low` before q5-qa H1). An 8-byte aligned masked value is reported too (`medium`, `uncertain`): skipping it as a .NET object pointer hid sleep-masked code (q5-qa F1), and in a host known by name only it did so until F1b.
  - **By name only.** The name matches, or V8's files lie next to the program, but the path does not pass: a per-user install (VS Code's default user installer in `%LOCALAPPDATA%\Programs`, Discord, Obsidian, Chrome installed per user), a user folder, another drive, no `ntdll.dll` in the module list. Any program can have a V8 file put next to it, so in a user folder that file is a name only. Severities: a stack return `medium`, executable memory as without a JIT (`low`, `medium` when writable or mapped). The evidence ends with "JIT host by name only; location not verified".
  - **No JIT.** `critical` as before.
  
  **What a JIT engine never lowers.** A thread start in memory no file stands behind is `critical` in every process: runtimes start their threads in their own modules. An allocation that a thread started in, that starts with a known stub or holds a PE image (also while sleep masking keeps it non-executable), or that a hook or an import slot leads into or through is judged as in a process without a JIT: a stack return into it stays `critical`, and a Chromium-sandbox hook into it is `critical`. The private memory a hook lowered as Chromium's sandbox leads into is the broker's: in a JIT host, a return into it is graded as that hook is, `low` (`medium` when Chromium is known by name only), also for an aligned value (real sandboxed children were not measured for such returns; the evidence says so). Such findings carry `jit_engine` and `not_lowered` (why) in the evidence instead of `lowered_by`. A sleep-masked return address that happens to be 8-byte aligned (about one in eight is) looks the same as a pointer to an object .NET keeps in memory it reserved as executable. It is `medium` in every JIT host, by name or by location, with `aligned` in the evidence: ghost-hunter cannot tell the two apart. The evidence always names the reason.
- **Chromium's sandbox is recognised the same way.** A hook of one of the ntdll functions Chromium's broker intercepts, into private memory, is `low` when a Chromium module (`chrome.dll`, `msedge.dll`, `libcef.dll`, `chrome_elf.dll`, `msedge_elf.dll`) or V8's files next to the program are at an install location by the rule above. Otherwise it is `medium`: "Chromium by name only; location not verified". That includes per-user Chrome and Electron apps (VS Code's default install, Discord, Obsidian). Any other hook into private memory is `critical`.
- **A runtime's own patches are recognised by their bytes, for clr.dll and coreclr.dll only.** At its install location, a change is `info` when it is one of these: a GC write barrier that the DLL's own file carries, copied over `JIT_WriteBarrier` (x86: into int3 filler, one per register) with only its address fields filled in; the slot number in a `mov reg, gs:[slot]` that reads the thread; the short functions that return the thread or domain; one data word in x86 clr.dll. Everything else, in particular int3 or an early return at any function, is `high`. This was measured on clr.dll 4.8 (x64 and x86), coreclr.dll 8.0.34 and 10.0.16. Another build, or a profiler or debugger that patches the runtime, may make other changes and be reported. Two things are not verified there, and an attacker who can write to the DLL can use them. The addresses in a barrier are only checked to be user-mode ones (x86: not at all), so a barrier can be pointed at another card table, and up to six bytes of each address can hold anything, code included; no instruction in the barrier jumps into them. After the end of a complete barrier, the rest of a longer one is accepted at its own offset, because an earlier copy leaves it there. The thread slot is only checked to be one of the 64 TLS slots in the TEB, not to be the one this runtime was given: a getter or a slot read redirected to another slot is `info`. `mscorwks.dll` (.NET 2.0 to 3.5) makes more kinds of changes, and `jvm.dll`, mono, MSYS and Cygwin were not measured: a change in one is `medium` with `uncertain`, `high` at an exported function, so a patch at an internal function there is not told apart from the runtime's own.
- **A change that reads as data can be skipped.** In every DLL except clr.dll and coreclr.dll, a changed aligned word away from an exported function is not reported when it now holds the address of mapped non-executable memory, or when it held a number smaller than the image (an offset table filled in at run time). A patch shaped like that is missed.
- **Security products that hook through code of their own** (not a plain jump into their DLL) are reported as hooks into memory no file stands behind, like the ASUS case above. A thread waiting inside a hook whose stub leads into a DLL is reported with the hook, not again as a stack return.
- **A thread whose start address is no longer mapped is not reported**, as in 0.2.0.
- **The memory map is read in full.** A process can make it as long as its committed memory allows; 250,000 regions (1 GB committed) took 4.4 s and 75 MB to scan.

## Layout

```
ghosthunter/collect.py   the live, read-only view of a process (ctypes: VirtualQueryEx, QueryWorkingSetEx, NtQueryInformationThread…)
ghosthunter/files.py     which paths a process names may be opened (local disks only)
ghosthunter/model.py     the snapshot: regions, modules, threads (no Windows needed)
ghosthunter/pe.py        enough PE parsing to rebuild what a DLL's code should be in memory
ghosthunter/analyze.py   the checks
ghosthunter/cli.py       output, grouping, --json, --dump
tests/                   synthetic snapshots, hostile-input cases, a PE builder, and the live harmless target
```

## License

MIT © kira
