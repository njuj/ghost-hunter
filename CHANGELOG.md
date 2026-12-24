# Changelog

## 0.3.2

### Security
- F1b: in a process known as a JIT host by name only (a renamed program next to a copy of clrjit.dll, or one in a user
  folder that loads the genuine clrjit.dll), a sleep-masked return address that is 8-byte aligned gave no finding: it
  was taken for a pointer to a JIT object and skipped. It is a `stack-return` at the by-name level (`medium`) now,
  with `aligned` in the evidence saying that it may be such a pointer. When a stack holds an unaligned value into the
  same memory too, that one is reported.
- F3b: int3, an early `ret`, `xor eax, eax; ret` or `mov eax, imm; ret` written into the genuine clr.dll or coreclr.dll
  was `info` ("patched its own code"), at an exported function too. Only changes whose bytes show that the runtime
  made them are `info` now: a GC write barrier from the DLL's own file copied over JIT_WriteBarrier (x86: into filler,
  per register), the thread-slot number in `mov reg, gs:[slot]`, the thread and domain getters, and one x86 data word.
  They were read from clr.dll 4.8 (x64, x86) and coreclr.dll 8 and 10 in 48 runs (workstation and server GC, concurrent
  or not, 10 MB to 1.5 GB heaps, x86 0.9 GB, W^X on and off): nothing else changed. Any other change there is `high`, or
  `critical` as stomping; a jump elsewhere in the same DLL, also by way of private memory, is not lowered as "hooked by
  clr.dll", and bytes that read as a data pointer are not skipped.
  A barrier is accepted only complete, or as a copy cut where the file's own bytes resume, compared up to its own end;
  the rest of a longer one may follow the last byte.
- mscorwks.dll (.NET 2.0 to 3.5), jvm.dll, mono, msys-2.0.dll and cygwin1.dll also patch themselves, in ways not (or
  not all) measured. A change in one at its install location was `info`; it is `medium` now with `uncertain`, `high` at an
  exported function, `critical` when kilobytes changed. Every .NET 2.0 to 3.5 process shows that `medium`.
- GH-1: a genuine JIT engine or Chromium process lowered findings in memory that something else marks as injected.
  A thread start in private memory was `high` instead of `critical` in any JIT host; a stack return into an
  allocation that a thread started in, that starts with a known stub, that holds a PE image, or that a hook or an
  import slot leads into was `info` (after a call) or `low` (masked) next to the `critical` finding on the same
  memory; and a hook of a Chromium-sandbox ntdll stub into such an allocation was `low`. A thread start is now
  `critical` in every process, and nothing in such an allocation is lowered: the evidence has `jit_engine` and
  `not_lowered` (why) instead of `lowered_by` (tests/test_gh1.py).
- GH-1 (q5-qa review of the change above, M1): an allocation holding a PE image or starting with a known stub
  was marked only while executable, so a sleep-masked one (allocated RWX, now RW) in a genuine JIT host still gave
  a masked return `low`, or no finding for an 8-byte aligned return value. Memory allocated executable is marked
  in either state now.
- GH-1 (same review, M2 and M3): a Chromium-sandbox hook into an allocation that an import slot also leads into
  stayed `low`, because the import table was read after the hooks; it is `critical` now. And a return after a
  call into the destination of a hook lowered as Chromium's sandbox became `critical` ("injected") next to the
  `low` hook ("expected") on the same memory; that memory keeps the JIT host's level again, as in 0.3.1.
- A genuine runtime DLL lent full JIT or Chromium trust to any program that loaded it: a native `evil.exe` in
  Downloads loading the installed `clrjit.dll` had its own private code at `info`/`low` (q5-qa, INFO-1). Full
  trust from a JIT or Chromium DLL now needs the program at an install location too, or for the .NET runtimes a
  CLR header in the program's image or in an image in its folder (per-user .NET apps keep it); otherwise the
  by-name level applies, with the reason in the evidence.
- A return into the memory a hook lowered as Chromium's sandbox leads into is graded as that hook: `low`, or
  `medium` when Chromium is known by name only, with `not_measured` in the evidence (q5-qa, R1). It was the JIT
  host's `info`, from the V8-heap reason, which does not apply to the broker's thunks; an 8-byte aligned masked
  return there is no longer skipped as a JIT object pointer. README: the test count is 91 (it said 74).
- `modified-code` reported a PE32 image in a 64-bit process (an IL-only .NET assembly: System.Numerics.dll and
  Microsoft.CSharp.dll from the GAC in PowerShell 5.1, eight framework assemblies and the app in .NET 8) as
  changed in 2 bytes: the expected bytes had its x86 relocation applied, which the 64-bit loader never does.
  Measured on dumps of processes the probes started themselves: all 10 PE32 images held their file's bytes at
  their relocation site. The expected image is now the file's unrelocated bytes there; any other byte is still a
  change (docs in the phase-5 S1c note).
- The CLR-header trust of the change above (q5-qa review, M1 and M2): any image with a CLR header in the program's
  folder counted, so a DLL dropped next to it restored full trust; now only `<program name>.dll`, the apphost's
  assembly. And any non-zero data directory 14 counted as a CLR header (size 1, rva 0); now it must lead to a COR20
  header inside the image with cb 0x48 and runtime version 2. README Limits names what still regains trust.
- The broker-memory grading of the change above lowered a return into a sandbox hook's destination also in a
  process that is no JIT host (rundll32.exe with the genuine chrome_elf.dll: critical before, `low` after; q5-qa
  gh1_broker_nonjit). It applies in a JIT host only now; elsewhere that return is `critical` again.
- The PE32 rule of the change above applies only to images whose COR20 header (in memory, cb 0x48) is flagged
  IL-only, which is what was measured; a native PE32 is compared relocated as before.
- q5-qa H1 (from phase 4): trust by install location or by a runtime DLL lowered unmarked private executable
  memory to `info`/`low` in any installed program a runtime DLL was loaded into (rundll32.exe, or notepad.exe after
  an injector's LoadLibrary of clrjit.dll). Such memory now stays at least `medium` (stack-return and
  unbacked-exec), with `uncertain: runtime-trusted process; memory shape not verified` in the evidence. A raise:
  real JIT memory in PowerShell, .NET and Chromium is `medium` too until the memory's shape is verified.
- Three more ways around that floor (q5-qa review of 08): an 8-byte aligned sleep-masked return in a runtime-trusted
  host gave no finding (now `medium`, `uncertain`); notepad.exe with the genuine chrome.dll lowered a
  sandbox-stub hook into shellcode, and a return there, to `low` (Chromium now also needs chrome.dll beside the
  program or in a version folder of it; otherwise `medium`); and a jump into private memory written into clr.dll,
  or int3 in a clr.dll in Temp, was "patched its own code", `info`, by name (a runtime's own patch now counts only
  at its install location and only while it stays inside the module; anything else is a hook at its usual level).
- Tests: the export-lookup speed guard measures CPU time (time.process_time) instead of wall-clock time, with the
  same 5 s limit, so a loaded machine no longer fails it (it failed once for q5-qa and once here under load).
- A hook of an ntdll function that Chromium's sandbox broker intercepts, into private memory, was lowered from
  `critical` to `low` when any module named `chrome.dll`, `chrome_elf.dll` or `libcef.dll` was loaded from any folder,
  or when two V8 files (even empty) lay next to the program. It is `low` now only when that module, or the program
  with the V8 files, is at an install location (the rule of the JIT entry below); otherwise `medium`, with "Chromium
  by name only; location not verified" in `evidence.lowered_by`. Per-user Chrome and Electron apps' broker hooks
  show `medium`.
- A JIT engine's or JIT host's name alone no longer lowers a severity fully. A process named `node.exe` or
  `powershell.exe` from a user folder, or one that loads a `clr.dll` from `%TEMP%`, had a stack return into private
  memory reported as `info` (after a call) or `low` (masked) instead of `critical`, and executable memory as `info`.
  - Full lowering now needs the DLL's path, or the program's for a host named like one, at its install location:
    `Windows\System32` or `SysWOW64`, `Windows\Microsoft.NET\Framework*`, or `Program Files*`, on the drive of the
    process's own `ntdll.dll`, with no `.` or `..` component and no other module at the same path.
  - A name at any other location (also a per-user install such as VS Code's default one) gives a stack return
    `medium`, executable memory its ordinary level and a thread start `high`, with "JIT host by name only; location
    not verified" in the evidence.
  - V8's files next to the program (`v8_context_snapshot.bin`, `snapshot_blob.bin`, `icudtl.dat`, even empty)
    give full lowering only when the program's own path passes the same check; next to a program in a user
    folder they count as a name only. Per-user Electron apps (VS Code's default install, Discord, Obsidian)
    therefore get `medium` for a stack return into generated code, not `info`.
- A scanned process could make ghost-hunter open files on a server it chose: the folder of a program started from
  a share (looked at for V8's files) and modules mapped from a drive letter mapped to a share. Opening them sends
  the scanning account's credentials to that server. Only paths on a local disk are opened now, by the same rules as
  njuj-forensics' `memcore.files.local_path`; what is refused is listed as `incomplete:`. Device paths without a
  drive letter were reported as `phantom-module` (high) because the lookup failed; they are listed as not opened
  instead, and a module deleted while mapped (`C:\$Extend\$Deleted\...`) is still a phantom (tests/test_paths.py).

### Output
- Text output escapes lone surrogates and unassigned code points as well as control, format and separator
  characters, and writes code points above U+FFFF as `\UXXXXXXXX` (they were `\u` plus five digits, which reads as
  two characters). A usage error repeats the offending argument escaped (argparse printed it raw), and the
  `--dump` folder is printed escaped.
- An internal error ends with exit code 2 and its traceback printed escaped, one line at a time; it used to end
  in a raw traceback with exit code 1, which means findings.
- `--dump` opens each file exclusively and never overwrites one already in the folder: the same bytes are
  kept, other content is left alone and the block is listed under `incomplete:`. With `--json` the report gains
  `dumps`: each copy's file, SHA-256, pid, process, rule, address, allocation start, requested and read size.

### Performance
- Comparing a module's code with its file skips equal 4 KB blocks at once, and `Process.module_at` uses a
  sorted lookup when modules do not overlap (otherwise the ordered search as before). Same results, checked
  against the previous code on 2,000 random comparisons and 200 module layouts (tests/test_fastpaths.py).
  RAMTRACE on an explorer.exe dump (367 modules): 44.6 s -> 9.8 s with identical findings.

## 0.3.1

### Output
- Text output: the severity symbols (heavy X, warning sign, bullet, middle dot) are gone; the severity word
  carries the result, and detail lines move two columns left to stay aligned. JSON output is unchanged.

## 0.3.0

A scanned process controls its own memory, its TEBs and PEB, the names of its modules, and sometimes
the file behind a mapped image (process herpaderping leaves any content at that path). This release
bounds everything read from them, keeps one process from ending the scan, and makes every finding
explain itself. Numbers below are from synthetic probes and from scans of my own Windows 11 PC,
measured on 0.2.0 and on this release.

### Security
- Memory of a whole-machine scan: every DLL file of every process was read whole and kept until the
  end, with each file's relocations expanded into a list (4.3 GB of files and 23 million relocation
  entries; peak 6.7 GB for 183 processes). Only headers are kept now; a file is read only when one of
  its code pages changed, only up to the end of its last section, and relocations are applied to the
  section being compared. Peak 127 MB for 202 processes, 67 s -> 48 s. A 200 MB installer's
  overlay is no longer read.
- Forged sizes in the file on disk: a relocation directory size of 1 GB made every scan of a process
  that maps it allocate 2 GB, and so did an executable section claiming 1 GB. A relocation table is
  now read no further than the file holds, and code is compared no further than the module is mapped.
- A delay-load table of non-zero descriptors was walked one pointer at a time (64 KB of them: 24.6 s).
  Each name table is now read at once, and at most 1,024 descriptors are read (0.2 s).
- Export lookup was linear per changed byte run: 60,000 exports and a code section changed every
  9 bytes took 27.8 s. Exports are now searched by bisection (0.75 s).
- Thread stacks: each TEB's stack bounds were trusted per thread, so 20 threads naming one 1 MB
  "stack" were read 20 times (10.6 s), and every distinct value cost a memory read. A stack range is
  now read once, all stacks of a process together are read up to 16 MB, and at most 4,096 values are
  checked for a `call` before them (20 threads naming one stack: 0.2 s; 32 distinct forged stacks:
  4.2 million reads of 60 MB before, 4,131 reads of 16 MB now). Returns into code made non-executable
  need no such check, so decoys cannot use up the budget that finds a sleep-masked implant.
- An import slot pointing into an allocation whose first page was never committed raised
  `AttributeError` and ended the whole scan. Fixed; and if one process's analysis fails for any reason,
  the error is listed for that process and the scan goes on.
- Terminal injection: export names (read from the DLL file), module paths and process names were
  printed raw, so `ESC`, a newline or U+202E could clear the screen, add a fake line or reverse a name.
  They are now shown escaped. `--dump` file names keep only letters, digits, `.`, `-` and `_` (a
  process started from an alternate data stream has `:` in its name), and one block is dumped once
  even when several findings point at it.

### Detection
- A thread waiting inside a function hooked by a security product, whose stub calls into the
  product's DLL, was reported as a critical `stack-return` next to the hook's own `medium` or `low`
  finding. It is now reported with the hook. Returns into code made non-executable are always kept.
- JIT hosts: GitHub's Windows runner gave 172 `medium` "sleeping code hidden as non-executable memory"
  findings with 0.2.0, all in its two .NET processes; 155 of the 172 addresses were 8-byte aligned. .NET
  keeps data in pages it reserved as executable, so a pointer to that data looked like a way back into
  masked code. In a JIT host, aligned values are now not taken as return addresses into such memory,
  and the rest are `low` (was `medium`). Outside JIT hosts nothing changed: such a return is critical.
- Every finding carries `evidence`: the allocation and its protections, the threads, the hooked
  functions and where they lead, the bytes changed. When a severity was lowered, `lowered_by` says why:
  which JIT engine is loaded, the Chromium sandbox pattern, a hook leading into a DLL or the program
  itself, a runtime that patches itself. A process treated as a JIT host only because of its name says
  so.
- Unchanged on every check: the nine live targets give the same findings as 0.2.0, and two
  whole-machine scans with 0.2.0 around one with this release differ only by processes that started or
  exited in between and by return addresses inside JIT code (`info`).

### Output
- JSON `schema_version: 2`, additive only: per finding `evidence`; per process `complete` and `limits`;
  top level `exited` (processes gone before they could be opened, also counted in `skipped`).
- The text report prints `incomplete:` lines for a process a limit stopped, also when it has no
  findings, and separates processes that exited from those that could not be opened.

### Known limitations
- Code pages still shared with the image section are not compared, so an image whose file was
  rewritten after mapping (herpaderping) is not detected, and changed pages of such an image are
  compared with the rewritten file.
- A process that forges its TEBs can use up the stack budgets; the process is then reported as
  incomplete, but return addresses past the budget are not looked at. Threads with more than 1 MB of
  committed stack are still skipped, as in 0.2.0.
- A process named like a JIT host, or one that loads a JIT engine, gets JIT-level severities for
  executable memory and stack returns. The evidence names the reason; it is not proof. In such a
  process a sleep-masked implant whose return address is 8-byte aligned is missed, and one that is not
  is `low`.
- The memory map is read in full: a process can make it as long as its committed memory allows
  (250,000 regions, 1 GB committed, took 4.4 s and 75 MB to scan).
- Changed code in a file larger than 512 MB is not compared; this is listed as a limit.
- A thread whose start address is no longer mapped is not reported, as in 0.2.0.
- The time limits in the tests are generous wall-clock bounds (5 s for a case that took 21 s on
  0.2.0); the other bounds are counted in bytes and reads.
