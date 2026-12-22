"""The fast paths give exactly what the straightforward versions they replaced gave."""

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ghosthunter.analyze import _diff_runs  # noqa: E402
from ghosthunter.model import MEM_IMAGE, Process, Region  # noqa: E402


def diff_runs_reference(a, b, skip, offset):
    """_diff_runs as it was before equal blocks were skipped (0.3.1)."""
    runs = []
    i, n = 0, min(len(a), len(b))
    while i < n:
        if a[i] != b[i] and not any(lo <= offset + i < hi for lo, hi in skip):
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


class DiffRuns(unittest.TestCase):
    def test_same_runs_as_before(self):
        rnd = random.Random(1)
        for trial in range(2000):
            n = rnd.choice([0, 1, 7, 100, 4095, 4096, 4097, 9000, 20000])
            a = bytearray(rnd.getrandbits(8) for _ in range(n)) if n < 200 else bytearray(rnd.randbytes(n))
            b = bytearray(a)
            for _ in range(rnd.randrange(0, 12)):          # a few changed runs, some close together
                if not n:
                    break
                at = rnd.randrange(n)
                for k in range(at, min(n, at + rnd.randrange(1, 20))):
                    b[k] = (b[k] + rnd.randrange(1, 256)) % 256
            if rnd.random() < 0.2:                         # different lengths: only the common part counts
                b += bytes(rnd.randrange(0, 50))
            offset = rnd.randrange(0, 0x10000)
            skip = [(lo, lo + rnd.randrange(1, 64)) for lo in
                    (offset + rnd.randrange(0, max(n, 1)) for _ in range(rnd.randrange(0, 4)))]
            with self.subTest(trial=trial):
                self.assertEqual(_diff_runs(bytes(a), bytes(b), skip, offset),
                                 diff_runs_reference(bytes(a), bytes(b), skip, offset))

    def test_identical_sections(self):
        data = bytes(range(256)) * 4096
        self.assertEqual(_diff_runs(data, data, [], 0), [])


class ModuleAt(unittest.TestCase):
    def process(self, spans):
        regions = [Region(base, size, base, 0x20, 0x20, MEM_IMAGE, f"C:\\m{i}.dll", True)
                   for i, (base, size) in enumerate(spans)]
        return Process(1, "x.exe", "C:\\x.exe", regions, [], None, False)

    def check(self, proc, probes):
        for addr in probes:
            want = next((m for m in proc.modules if m.contains(addr)), None)
            self.assertIs(proc.module_at(addr), want, hex(addr))

    def test_same_module_as_a_linear_search(self):
        rnd = random.Random(2)
        for trial in range(200):
            spans, pos = [], 0x10000
            for _ in range(rnd.randrange(0, 30)):
                pos += rnd.randrange(0, 0x3000)
                size = rnd.randrange(0x1000, 0x8000)
                spans.append((pos, size))
                pos += size
            proc = self.process(spans)
            self.assertIsNotNone(proc._module_starts)
            self.check(proc, [rnd.randrange(0, pos + 0x10000) for _ in range(200)] +
                       [b for b, _ in spans] + [b + s - 1 for b, s in spans] + [b + s for b, s in spans])

    def test_overlapping_modules_fall_back_to_the_ordered_search(self):
        proc = self.process([(0x10000, 0x8000), (0x14000, 0x2000), (0x30000, 0x1000)])
        self.assertIsNone(proc._module_starts)
        self.check(proc, range(0xF000, 0x32000, 0x400))


if __name__ == "__main__":
    unittest.main()
