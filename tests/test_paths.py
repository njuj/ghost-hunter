"""Paths a scanned process names (its program, the files behind its mappings) are only opened on a local disk:
opening a file on a share makes Windows authenticate to that server. Every file call is recorded and paths on the
made-up host srv.invalid are never passed to the real functions, so no test touches a network."""

import builtins
import ntpath
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ghosthunter import files  # noqa: E402
from ghosthunter.analyze import Context, analyze  # noqa: E402
from ghosthunter.files import local_path, not_local_limits  # noqa: E402
from ghosthunter.model import Process  # noqa: E402
from test_analyze import (DLL_BASE, DLL_PE, EXE_BASE, EXE_PE, HEAP, MEM_PRIVATE, RWX, Memory, Region,  # noqa: E402
                          image_regions, load)

SHARE = "srv.invalid"
EXE, DLL = rf"\\{SHARE}\share\app.exe", rf"\\{SHARE}\share\fake.dll"


class Recorder:
    """Wraps the file functions: records every path, answers "not found" for the share without calling them."""

    def __init__(self, test):
        self.paths = []
        real_open, real_exists, real_lstat = builtins.open, os.path.exists, os.lstat

        def guard(real, missing):
            def call(path, *a, **kw):
                self.paths.append(os.fspath(path) if isinstance(path, (str, os.PathLike)) else path)
                if SHARE in str(path):
                    if missing is FileNotFoundError:
                        raise FileNotFoundError(path)
                    return missing
                return real(path, *a, **kw)
            return call
        for target, real, missing in (("builtins.open", real_open, FileNotFoundError),
                                      ("os.path.exists", real_exists, False),
                                      ("os.lstat", real_lstat, FileNotFoundError)):
            p = mock.patch(target, guard(real, missing))
            p.start()
            test.addCleanup(p.stop)

    def on_share(self):
        return [p for p in self.paths if SHARE in str(p)]


class LocalPath(unittest.TestCase):
    def test_share_device_and_relative_paths_are_refused_without_a_file_call(self):
        rec = Recorder(self)
        for p in [DLL, rf"\\?\UNC\{SHARE}\share\a.dll", rf"\Device\Mup\{SHARE}\share\a.dll", f"//{SHARE}/share/a.dll",
                  r"\\.\pipe\x", r"C:\dir\NUL.txt", r"C:\dir\a.dll:stream", "a.dll", "C:a.dll", "", None]:
            with self.subTest(p):
                self.assertIsNone(local_path(p))
        self.assertEqual(rec.on_share(), [])

    def test_a_local_file_is_accepted(self):
        with tempfile.NamedTemporaryFile(suffix=".dll", delete=False) as f:
            self.addCleanup(os.unlink, f.name)
        self.assertEqual(local_path(f.name), f.name)

    @unittest.skipUnless(sys.platform == "win32", "drive letters are Windows")
    def test_a_drive_letter_mapped_to_a_share_is_refused(self):
        with mock.patch.object(files, "_drive_type", return_value=4):     # DRIVE_REMOTE
            self.assertIsNone(local_path(r"C:\Windows\System32\kernel32.dll"))

    def test_a_folder_linked_to_a_share_is_refused(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, folder)
        link, real_lstat = os.path.join(folder, "link"), os.lstat
        target = rf"\\{SHARE}\share" if os.name == "nt" else f"//{SHARE}/share"
        link_stat = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(files.os, "lstat", lambda p: link_stat if p == link else real_lstat(p)), \
                mock.patch.object(files.os, "readlink", lambda p: target):
            self.assertIsNone(local_path(os.path.join(link, "a.dll")))


class Analysis(unittest.TestCase):
    def test_a_process_on_a_share_is_analysed_without_opening_its_files(self):
        mem = Memory()
        mem.put(HEAP, b"\x90" * 0x1000)
        regions = (image_regions(EXE_BASE, EXE, load(mem, EXE_BASE, EXE_PE))
                   + image_regions(DLL_BASE, DLL, load(mem, DLL_BASE, DLL_PE))
                   + [Region(HEAP, 0x1000, HEAP, RWX, RWX, MEM_PRIVATE)])
        mem.dirty.add(DLL_BASE + 0x1000)               # a changed code page: its file would be read to compare
        proc = Process(4242, "app.exe", EXE, regions, [], EXE_BASE, False, mem.read, mem.private_pages)
        rec = Recorder(self)
        analyze(proc, Context())
        self.assertEqual(rec.on_share(), [])

    def test_what_was_refused_is_listed_as_a_limit(self):
        limits = not_local_limits(EXE, {DLL})
        self.assertEqual(len(limits), 2)
        self.assertIn("program is not on a local disk", limits[0])
        self.assertIn("1 module file(s) not opened", limits[1])
        self.assertIn(DLL, limits[1])
        many = not_local_limits(None, {rf"\\{SHARE}\share\{i}.dll" for i in range(7)})
        self.assertTrue(many[0].startswith("7 module file(s)") and many[0].endswith(", ..."))
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            self.addCleanup(os.unlink, f.name)
        self.assertEqual(not_local_limits(f.name, set()), [])


@unittest.skipUnless(sys.platform == "win32", "live collection needs Windows")
class Live(unittest.TestCase):
    def test_mappings_on_a_share_are_not_opened_and_not_called_phantom(self):
        from ghosthunter import collect
        on_share = lambda nt: rf"\\{SHARE}\share\{ntpath.basename(nt)}"     # noqa: E731
        with mock.patch.object(collect, "dos_path", on_share):
            rec = Recorder(self)
            proc, lp = collect.snapshot(os.getpid())
            with lp:
                found = analyze(proc)
        self.assertEqual(rec.on_share(), [])
        self.assertEqual([f for f in found if f.rule == "phantom-module"], [])
        self.assertTrue(any("module file(s) not opened" in x for x in proc.limits), proc.limits)

    def test_a_module_deleted_while_mapped_is_still_a_phantom(self):
        from ghosthunter import collect
        deleted = lambda nt: r"C:\$Extend\$Deleted\00AB0000000012345678"      # noqa: E731
        with mock.patch.object(collect, "dos_path", deleted):
            proc, lp = collect.snapshot(os.getpid())
            with lp:
                found = analyze(proc)
        self.assertTrue([f for f in found if f.rule == "phantom-module"])
        self.assertFalse([x for x in proc.limits if "module file(s) not opened" in x])


if __name__ == "__main__":
    unittest.main()
