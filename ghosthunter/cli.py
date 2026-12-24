"""ghost-hunter: find code injected into running Windows processes. Read-only.
Exit codes: 0 nothing at or above --fail-on · 1 findings · 2 could not run."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import traceback
import unicodedata

from . import __version__
from .model import RANK, SEVERITIES, Finding, Process

COLOR = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="ghost-hunter",
                                 description="Find code injected into running Windows processes: reflective DLLs, "
                                             "shellcode threads, hollowed processes, hooks and stomped modules.")
    ap.add_argument("--pid", type=int, action="append", default=[], help="scan this process (repeatable); default: all")
    ap.add_argument("--name", action="append", default=[], help="scan processes with this exe name (repeatable)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide findings below this (default: low)")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 at or above this (default: high)")
    ap.add_argument("--dump", metavar="DIR", help="save suspicious memory regions here for offline analysis")
    ap.add_argument("--no-color", action="store_true", help="plain output")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def _ansi(enabled: bool):
    if enabled and os.name == "nt":
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x4)
    return (lambda s, c: f"\x1b[{c}m{s}\x1b[0m") if enabled else (lambda s, c: s)


def _hex(b: bytes) -> str:
    return " ".join(f"{x:02x}" for x in b[:16])


# Cs: a lone surrogate (a Windows name can hold one) cannot be written to a UTF-8 stream and would show as "?";
# Cn: unassigned in this Python's Unicode version, which a later version (or the terminal's) may make a format character
_UNSAFE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Cn"))


def _escaped(c: str) -> str:
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def clean(text: str) -> str:
    """Text that came from a process (its name, module paths, export names) or from the command line, safe to
    print: control, format (bidi, zero-width, tag), line-separator, lone-surrogate and unassigned characters are
    shown escaped (newline and tab too: a title or detail is one line), so they cannot move the cursor, add a line
    or reverse a name."""
    return "".join(_escaped(c) if unicodedata.category(c) in _UNSAFE else c for c in text)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(clean(message))     # argparse quotes the offending argument (a name can start with -)


def render(results: list[tuple[Process, list[Finding]]], skipped: int, elapsed: float, min_sev: str, color: bool,
           exited: int = 0) -> str:
    paint = _ansi(color)
    lines = [paint(f" ghost-hunter v{__version__}", "1;36") +
             paint(f"  ·  {len(results)} processes  ·  {elapsed:.1f}s", "2"), ""]
    counts = dict.fromkeys(SEVERITIES, 0)
    # the same medium/low finding in many processes is one system-wide tool (an overlay, a theming engine),
    # not many separate events: show it once
    seen: dict[tuple, list[tuple[Process, Finding]]] = {}
    for proc, findings in results:
        for f in findings:
            if RANK[f.severity] >= RANK["medium"]:
                seen.setdefault((f.rule, f.severity, f.title), []).append((proc, f))
    wide = {k for k, v in seen.items() if len({p.pid for p, _ in v}) >= 4}
    shown_wide = [k for k in wide if RANK[k[1]] <= RANK[min_sev]]
    if shown_wide:
        lines.append(paint(" across many processes", "1") + paint("  (one tool, not separate events)", "2"))
        for k in sorted(shown_wide, key=lambda k: (RANK[k[1]], -len(seen[k]))):
            f = seen[k][0][1]
            n = len({p.pid for p, _ in seen[k]})
            lines.append(f"   {paint(f'{f.severity.upper():<8}', COLOR[f.severity])} {clean(f.title)}"
                         + paint(f"  in {n} processes", "2"))
            lines.append(paint(f"            └ {clean(f.detail)}", "2"))
        lines.append("")
    for proc, findings in results:
        for f in findings:
            counts[f.severity] += 1
        shown = [f for f in findings if RANK[f.severity] <= RANK[min_sev] and (f.rule, f.severity, f.title) not in wide]
        if not shown and not proc.limits:
            continue
        arch = " (32-bit)" if proc.wow64 else ""
        lines.append(paint(f" {clean(proc.name)}", "1") + paint(f"  pid {proc.pid}{arch}  {clean(proc.path or '')}", "2"))
        for f in shown:
            where = f"  {f.address:#x}" if f.address is not None else ""
            tech = f"  {f.technique}" if f.technique else ""
            lines.append(f"   {paint(f'{f.severity.upper():<8}', COLOR[f.severity])} {clean(f.title)}"
                         + paint(where + tech, "2"))
            lines.append(paint(f"            └ {clean(f.detail)}", "2"))
            if f.preview and RANK[f.severity] <= RANK["high"]:
                lines.append(paint(f"              {_hex(f.preview)}", "35"))
        for limit in proc.limits:
            lines.append(paint(f"   incomplete: {clean(limit)}", "33"))
        lines.append("")
    if skipped - exited:
        lines.append(paint(f" {skipped - exited} processes could not be opened (protected processes; without administrator rights, also other users' and system processes)", "2"))
    if exited:
        lines.append(paint(f" {exited} processes exited before they could be opened", "2"))
    incomplete = sum(1 for p, _ in results if p.limits)
    if incomplete:
        lines.append(paint(f" {incomplete} process{'es' if incomplete > 1 else ''} not examined in full: see 'incomplete' above", "33"))
    summary = "  ·  ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) or "nothing injected found"
    lines.append(paint(f" {summary}", "1"))
    return "\n".join(lines) + "\n"


def dump(proc: Process, findings: list[Finding], folder: str) -> list[dict]:
    """Save the memory behind each finding up to high severity, one file per block. A file already in the folder is
    never overwritten: one with the same bytes is kept as the copy, a different one is listed as a limit. Each copy
    is returned with its SHA-256 and where it came from."""
    os.makedirs(folder, exist_ok=True)
    written, done = [], set()
    name = re.sub(r"[^\w.-]", "_", proc.name)            # a process name can hold ':' (an alternate data stream)
    for f in findings:
        if f.address is None or not f.size or RANK[f.severity] > RANK["high"] or f.rule in ("modified-code",):
            continue
        r = proc.region_at(f.address)
        start = f.address if r is None else r.alloc_base
        size = min(f.size, 64 << 20)
        if (start, size) in done:                         # pe-in-memory, shellcode and thread-start can share one block
            continue
        done.add((start, size))
        data = proc.read(start, size)
        path = os.path.join(folder, f"{name}_{proc.pid}_{f.address:#x}_{f.rule}.bin")
        try:
            with open(path, "xb") as fh:
                fh.write(data)
        except FileExistsError:
            if not (os.path.isfile(path) and not os.path.islink(path) and _same_bytes(path, data)):
                proc.limits.append(f"--dump: {os.path.basename(path)} is already in {folder} with other content; "
                                   f"not overwritten, this block was not saved")
                continue
        written.append({"file": path, "sha256": hashlib.sha256(data).hexdigest(), "pid": proc.pid,
                        "process": proc.name, "rule": f.rule, "address": f"{f.address:#x}", "start": f"{start:#x}",
                        "requested": size, "size": len(data)})
    return written


def _same_bytes(path: str, data: bytes) -> bool:
    with open(path, "rb") as fh:
        return fh.read(len(data) + 1) == data


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug: Python's traceback, escaped (it can quote process data); 2, not 1 (findings)
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(clean(line), file=sys.stderr)
        return 2


def _main(argv: list[str] | None) -> int:
    for s in (sys.stdout, sys.stderr):   # a piped Windows console is cp1252: never crash on a glyph
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    if sys.platform != "win32":
        print("ghost-hunter: this scans live Windows processes, so it needs Windows", file=sys.stderr)
        return 2
    from . import collect
    from .analyze import Context, analyze

    started = time.perf_counter()
    ctx = Context()
    threads = collect.all_threads()
    names = {n.lower() for n in args.name}
    targets = [(pid, name) for pid, name, _ in collect.list_processes()
               if pid not in (0, 4) and pid != os.getpid()
               and (not args.pid and not names or pid in args.pid or name.lower() in names)]
    results, skipped, exited, dumped = [], 0, 0, []
    for pid, name in targets:
        try:
            proc, lp = collect.snapshot(pid, name, threads)
        except OSError as e:
            skipped += 1
            exited += e.errno == collect.ERROR_INVALID_PARAMETER     # the pid is gone
            continue
        with lp:
            try:
                findings = analyze(proc, ctx)
            except OSError:
                skipped += 1
                continue
            except Exception as e:                        # one process's memory must not end the scan of the others
                findings = []
                proc.limits.append(f"analysis stopped: {type(e).__name__}: {e}")
            if lp.exited():
                proc.limits.append("the process exited during the scan")
            if args.dump:
                dumped += dump(proc, findings, args.dump)
        results.append((proc, findings))
    elapsed = time.perf_counter() - started
    if (args.pid or names) and not results:
        print("ghost-hunter: no matching process could be opened", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"version": __version__, "schema_version": 2, "skipped": skipped, "exited": exited, "processes": [
            {"pid": p.pid, "name": p.name, "path": p.path, "wow64": p.wow64, "complete": not p.limits, "limits": p.limits,
             "findings": [f.to_dict() for f in fs]} for p, fs in results],
            **({"dumps": dumped} if args.dump else {})}, indent=2))
    else:
        color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render(results, skipped, elapsed, args.min_severity, color, exited))
        if dumped:
            print(f" dumped {len(dumped)} region(s) to {clean(args.dump)}")
    worst = min((RANK[f.severity] for _, fs in results for f in fs), default=99)
    return 1 if worst <= RANK[args.fail_on] else 0
