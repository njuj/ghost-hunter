"""Which paths a scanned process names may be opened. The program path and the files behind its mappings come from
the process: one started from, or mapping a DLL from, a network share would make the scanner connect there, and
Windows sends the scanning account's credentials to any server it opens a file on. Only files on a local disk are
looked at.
"""

from __future__ import annotations

import os
import re
import stat

_DRIVE = re.compile(r"[A-Za-z]:\\")
# Win32 device names: "C:\dir\NUL.txt" opens the NUL device, so they are refused in any path component
_DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$"} | \
    {f"{p}{n}" for p in ("com", "lpt") for n in [*"0123456789", "\u00b9", "\u00b2", "\u00b3"]}
_LOCAL_DRIVES = {2, 3, 5, 6}          # GetDriveTypeW: removable, fixed, cdrom, ramdisk (not remote 4, unknown 0/1)
REPARSE_POINT = 0x400                  # FILE_ATTRIBUTE_REPARSE_POINT
MAX_LINKS = 8


def local_path(path: str | None) -> str | None:
    """`path` when it names a file on a local disk, else None. Decided from the text (and, on Windows, the drive's
    type), then from the path's folders without following them: a symbolic link or junction is followed only to a
    target that passes the same test, and any other reparse point (a cloud placeholder, an app alias) is refused.
    A folder that cannot be looked at (access denied) is refused too. Nothing is opened for a refused path."""
    p = _local_text(path)
    return p if p is not None and _links_stay_local(p, 0) else None


def not_local_limits(path: str | None, mapped: set[str]) -> list[str]:
    """What was not looked at because the process named it outside a local disk (opening it could send this
    account's credentials to the server the process chose)."""
    out = []
    if path and local_path(path) is None:
        out.append(f"the program is not on a local disk ({path}): the files next to it were not looked at")
    if mapped:
        names = sorted(mapped)
        out.append(f"{len(names)} module file(s) not opened, so their code was not compared: not on a local disk, or "
                   f"behind a folder that could not be checked for links: {', '.join(names[:5])}"
                   + (", ..." if len(names) > 5 else ""))
    return out


def _links_stay_local(p: str, depth: int) -> bool:
    if depth > MAX_LINKS:
        return False
    sep = "\\" if os.name == "nt" else "/"
    root, parts = (p[:3], p[3:].split(sep)) if os.name == "nt" else ("/", p[1:].split(sep))
    cur = root
    for i, part in enumerate(parts):
        if not part:
            continue
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            return True                    # confirmed absent here (or under a file): opening it fails locally
        except OSError:
            return False                   # access denied, a drive not ready, ...: what is there is unknown
        if not (stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & REPARSE_POINT):
            continue
        try:
            target = os.readlink(cur)      # reads the link itself, not what it points to
        except (OSError, ValueError):
            return False                   # a reparse point that is not a link
        if not os.path.isabs(target) and not target.startswith("\\\\"):
            target = os.path.join(os.path.dirname(cur), target)
        q = _local_text(os.path.join(target, *[x for x in parts[i + 1:] if x]))
        return q is not None and _links_stay_local(os.path.normpath(q), depth + 1)
    return True


def _local_text(path: str | None) -> str | None:
    if not path or "\0" in path or len(path) > 32767:
        return None
    if os.name != "nt":
        return path if path.startswith("/") and not path.startswith("//") else None
    p = path.replace("/", "\\")
    for prefix in ("\\\\?\\", "\\??\\"):              # \\?\C:\... and \??\C:\... name the same local file
        if p.startswith(prefix) and _DRIVE.match(p, len(prefix)):
            p = p[len(prefix):]
    if not _DRIVE.match(p) or ":" in p[2:] or "\\\\" in p[2:]:   # UNC, device, relative, drive-relative, streams
        return None
    if any(part.split(".", 1)[0].rstrip(" ").lower() in _DEVICES for part in p[3:].split("\\")):
        return None
    if _drive_type(p[:3]) not in _LOCAL_DRIVES:       # a drive letter mapped to a network share
        return None
    return p


def _drive_type(root: str) -> int:
    import ctypes
    return ctypes.windll.kernel32.GetDriveTypeW(root)
