"""The native (C) and GPU (OpenCL) engines must give the Python code's results.

Run from the repository root:  python -m unittest discover -s tests -t .
Tests that need the C library or a GPU are skipped when those are missing
(build with: python -m pip install ziglang && python scripts/native_tools.py build).
"""
import os
import random
import sys
import tempfile
import unittest
import unittest.mock
from itertools import permutations

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import native  # noqa: E402
from native import crib  # noqa: E402
from ngram_scoring import load_ngram_scores, ngram_total, resolve_ngram_path, text_to_codes  # noqa: E402
from transposition_core import make_decryptor, make_permuter  # noqa: E402

LAYOUTS = ("write_rows_read_cols", "write_rows_read_rows", "write_cols_read_rows", "write_cols_read_cols")
ENGLISH = ("THEQUICKBROWNFOXJUMPSOVERTHELAZYDOGWHILETHEFARMERWATCHESFROMTHEPORCHANDTHESUNSETSBEHINDTHE"
           "HILLSTHECHILDRENPLAYINTHEFIELDUNTILTHEIRMOTHERCALLSTHEMHOMEFORSUPPERANDTHEDAYCOMESTOANEND")


def need_native(test):
    if not native.available():
        test.skipTest("native engines not built (python scripts/native_tools.py build)")


def encrypt_columnar(plain_codes, width, layout, order):
    """Ciphertext c with make_permuter(c, order) == plain (encryption for the layout)."""
    n = len(plain_codes)
    src = make_permuter(n, width, layout)(bytes(range(n)), list(order))
    out = [0] * n
    for i, s in enumerate(src):
        out[s] = plain_codes[i]
    return bytes(out)



def reference_records(codes, crib_pos, valtab, ncombo, width, mode, prefix, periods, min_checks,
                   start_tail=None, max_orders=None):
    """Test-only reference search (the toolkit runs the C engine): ([(column order, combo, order, period, checks)], orders).

    A clue's implied key values under all alphabet combos are held side by side
    in one integer, one byte per combo. XOR of two clues then has a zero byte
    exactly in the combos where they agree, so one pass over the clues tests
    every combo, and it stops at the clue that leaves no combo standing."""
    n, ncrib = len(codes), len(crib_pos)
    implied = [[int.from_bytes(valtab[k * 26 + letter::ncrib * 26], "little") for letter in range(26)]
               for k in range(ncrib)]                    # values 0-25: no carry between the bytes below
    sevens, tops = (int.from_bytes(bytes([b]) * ncombo, "little") for b in (0x7F, 0x80))
    permute = make_permuter(n, width, mode)              # moves bytes: positions go through as low and high byte
    low, high = bytes(i % 256 for i in range(n)), bytes(i // 256 for i in range(n))
    fixed = [(period, crib.same_slot_pairs(crib_pos, period)) for period in periods]
    records, orders = [], 0
    for tail in permutations(sorted(c for c in range(width) if c not in prefix)):
        if start_tail is not None and list(tail) < list(start_tail):
            continue
        if max_orders is not None and orders >= max_orders:
            break
        orders += 1
        key = list(prefix) + list(tail)
        src = permute(low, key)
        slots = [src[p] for p in crib_pos]
        if n > 256:
            src = permute(high, key)
            slots = [s + 256 * src[p] for s, p in zip(slots, crib_pos)]
        values = [row[codes[s]] for row, s in zip(implied, slots)]
        found = []
        for period, pairs in fixed:                      # order 0: key slot = plaintext position mod period
            differ = 0
            for a, b in pairs:
                differ |= values[a] ^ values[b]
                if (differ + sevens) & tops == tops:     # no zero byte left: every combo has failed
                    break
            else:
                found.append((0, period, len(pairs), differ))
        for period in periods:                           # order 1: key slot = ciphertext position mod period
            differ, checks, last = 0, 0, {}
            for slot, value in zip(slots, values):
                slot %= period
                if slot in last:
                    checks += 1
                    differ |= last[slot] ^ value
                    if (differ + sevens) & tops == tops:
                        break
                last[slot] = value
            else:
                found.append((1, period, checks, differ))
        if found:
            records += [(key, combo, order, period, checks) for combo in range(ncombo)
                        for order, period, checks, differ in found
                        if checks >= min_checks and not (differ >> (8 * combo)) & 255]
    return records, orders


def with_sizes(sizes, search, *args):
    """[(orders per work-item, GPU search(*args))] for each of ``sizes``.
    Setting the size keeps the tests off gpu.tuned_per_item, whose first run on a
    machine benchmarks the GPU and writes into scripts/native/build. The small
    sizes only get small searches: with sizes 1 and 16, launches of 8! orders and
    more took 40 s and longer on an NVIDIA T550 while a second process used it."""
    from native import gpu
    results = []
    for size in sizes:
        with unittest.mock.patch.object(gpu, "PER_ITEM", size):
            results.append((size, search(*args)))
    return results


class DescriptorTests(unittest.TestCase):
    def test_descriptors_match_make_permuter(self):
        rng = random.Random(1)
        for length in (13, 50, 97, 98, 200, 256):
            for width in range(2, 17):
                if width > length:
                    continue
                for layout in LAYOUTS:
                    read_rows, lengths, remainder, partial_base, desc = native.columnar_descriptors(
                        length, width, layout, range(length))
                    permute = make_permuter(length, width, layout)
                    for _ in range(3):
                        key = rng.sample(range(width), width)
                        start, rank, prank, s, pr = {}, {}, {}, 0, 0
                        for j, c in enumerate(key):
                            start[c], rank[c] = s, j
                            s += lengths[c]
                            if c < remainder:
                                prank[c], pr = pr, pr + 1
                        got = [start[c] + b if k == 0 else rank[c] + b if k == 1 else partial_base + prank[c]
                               for c, b, k in desc]
                        self.assertEqual(got, list(permute(bytes(range(length)), key)), (length, width, layout))

    def test_source_positions_match_make_permuter_on_letters(self):
        rng = random.Random(2)
        for length in (60, 97, 255, 256, 257, 300, 517):
            for width in (7, 13):
                for layout in LAYOUTS:
                    key = rng.sample(range(width), width)
                    src = crib.source_positions(length, width, layout, key)
                    for _ in range(2):
                        codes = bytes(rng.randrange(26) for _ in range(length))
                        self.assertEqual(bytes(codes[s] for s in src), make_decryptor(codes, width, layout)(key))


class TranspositionSearchTests(unittest.TestCase):
    def setUp(self):
        need_native(self)

    def test_bruteforce_matches_the_python_loop(self):
        from native import perm
        rng = random.Random(3)
        for size in (3, 4):
            model = load_ngram_scores(resolve_ngram_path(size))
            for width in range(2, 8):
                for layout in LAYOUTS:
                    order = rng.sample(range(width), width)
                    for text in (encrypt_columnar(text_to_codes(ENGLISH[:90]), width, layout, order),
                                 bytes(rng.randrange(26) for _ in range(61))):
                        ciphertext = "".join(chr(c + 65) for c in text)
                        decrypt = make_decryptor(text, width, layout)
                        best, best_total = None, -1
                        for p in permutations(range(width)):          # the solver's loop, by n-gram total
                            total = ngram_total(decrypt(p), model.scores, size)
                            if total > best_total:
                                best, best_total = list(p), total
                        self.assertEqual(perm.best_order(ciphertext, width, layout, model), best,
                                         (size, width, layout))

    def test_order_total_matches_ngram_total(self):
        from native import perm
        rng = random.Random(4)
        model = load_ngram_scores(resolve_ngram_path(5))
        codes = bytes(rng.randrange(26) for _ in range(333))
        for width in (3, 9, 20):
            for layout in LAYOUTS:
                order = rng.sample(range(width), width)
                self.assertEqual(perm.order_total(codes, width, layout, model, order),
                                 ngram_total(make_decryptor(codes, width, layout)(order), model.scores, 5))

    def test_annealing_recovers_a_planted_transposition(self):
        from native import perm
        from transposition_core import letter_entropy
        model = load_ngram_scores(resolve_ngram_path(4))
        rng = random.Random(5)
        random.seed(5)
        plain = text_to_codes(ENGLISH)
        for width, layout in ((8, "write_rows_read_cols"), (11, "write_cols_read_rows")):
            order = rng.sample(range(width), width)
            ciphertext = "".join(chr(c + 65) for c in encrypt_columnar(plain, width, layout, order))
            factor = letter_entropy(plain) ** 0.5
            start = list(range(width))
            random.shuffle(start)
            best, score = perm.anneal(ciphertext, width, layout, model, factor, start, 20.0, 0.97, 300, 1)
            count = len(plain) - 3
            found = make_decryptor(text_to_codes(ciphertext), width, layout)(best)
            # the reported score is the solvers' fitness of the returned order ...
            self.assertEqual(score, (ngram_total(found, model.scores, 4) / count) * factor)
            # ... and the climb reached at least the true key's fitness. (It may find a better-scoring
            # neighbour: with width 8 here, shifting every column by one reads the text one letter later,
            # which this 4-gram model scores higher than the true text.)
            self.assertGreaterEqual(score, (ngram_total(plain, model.scores, 4) / count) * factor, (width, layout))


class KnownPlaintextTests(unittest.TestCase):
    def setUp(self):
        need_native(self)

    def cases(self):
        rng = random.Random(6)
        for length in (60, 97, 300):
            codes = bytes(rng.randrange(26) for _ in range(length))
            start = rng.randrange(0, length - 30)
            crib_pos = list(range(start, start + 12)) + list(range(start + 20, start + 28))
            crib_plain = [rng.randrange(26) for _ in crib_pos]
            yield codes, crib_pos, crib_plain

    def test_python_c_and_gpu_agree(self):
        from native import gpu, opencl
        combos = crib.make_combos({"AZ": crib.ALPHABET, "KW": "ZEBRASCDFGHIJKLMNOPQTUVWXY"})
        for codes, crib_pos, crib_plain in self.cases():
            valtab = crib.value_table(combos, crib_plain)
            for width, prefix in ((5, ()), (7, ()), (9, (3, 0))):
                for layout in LAYOUTS:
                    args = (codes, crib_pos, valtab, len(combos), width, layout, prefix, list(range(1, 31)), 2)
                    python = reference_records(*args)
                    self.assertEqual(python, crib.native_records(*args), (len(codes), width, layout))
                    if opencl.pick_device() is not None and len(codes) <= 256:
                        sizes = gpu.PER_ITEM_CHOICES if width == 5 else gpu.PER_ITEM_CHOICES[-1:]
                        for size, (records, _) in with_sizes(sizes, gpu.crib_records, *args):
                            self.assertEqual(sorted(python[0]), sorted(records),
                                             (len(codes), width, layout, size))

    def test_planted_solution_is_found(self):
        rng = random.Random(7)
        plain = text_to_codes(ENGLISH[:120])
        width, layout, order, period = 7, "write_rows_read_cols", [3, 0, 6, 2, 5, 1, 4], 6
        key = [rng.randrange(26) for _ in range(period)]
        middle = bytes((p + key[i % period]) % 26 for i, p in enumerate(plain))        # Vigenere, then transpose
        ciphertext = "".join(chr(c + 65) for c in encrypt_columnar(middle, width, layout, order))
        known = [(i, chr(plain[i] + 65)) for i in list(range(10, 22)) + list(range(60, 70))]
        from crib_columnar_search import run_search
        hits, tests, min_checks, combos = run_search(ciphertext, known, range(7, 8), range(1, 13),
                                                     {"AZ": crib.ALPHABET}, report=lambda *_: None)
        found = [h for h in hits if h["column_order"] == order and h["layout"] == layout and h["period"] == period
                 and h["combo"] == "AZ/AZ vigenere" and h["order"] == crib.ORDERS[0]]
        self.assertTrue(found)
        self.assertTrue(all(ch == "?" or ch == chr(p + 65) for ch, p in zip(found[0]["plaintext"], plain)))


class GpuTests(unittest.TestCase):
    def setUp(self):
        from native import opencl
        need_native(self)
        if opencl.pick_device() is None:
            self.skipTest("no OpenCL GPU")

    def test_gpu_bruteforce_matches_cpu(self):
        from native import gpu, opencl
        model = load_ngram_scores(resolve_ngram_path(4))
        rng = random.Random(8)
        for _, _, props in opencl.devices():
            os.environ["CCT_GPU_DEVICE"] = props["name"]
            gpu._contexts.clear()
            try:
                for width in (6, 8, 9):
                    for layout in LAYOUTS:
                        codes = bytes(rng.randrange(26) for _ in range(150))
                        ciphertext = "".join(chr(c + 65) for c in codes)
                        os.environ["CCT_GPU"] = "0"
                        from native import perm
                        cpu = perm.best_order(ciphertext, width, layout, model)
                        sizes = gpu.PER_ITEM_CHOICES if width == 6 else gpu.PER_ITEM_CHOICES[-1:]
                        for size, order in with_sizes(sizes, gpu.best_order, codes, width, layout, model):
                            self.assertEqual(order, cpu, (props["name"], width, size))
            finally:
                os.environ.pop("CCT_GPU_DEVICE", None)
                os.environ.pop("CCT_GPU", None)
                gpu._contexts.clear()

    def test_tuning_keeps_the_fastest_size_and_measures_once(self):
        """tuned_per_item: one benchmark per size, the fastest size cached in the
        tuning file and used by both searches; the real benchmark runs on both kernels."""
        from native import gpu, opencl, perm
        model = load_ngram_scores(resolve_ngram_path(4))
        codes = text_to_codes(ENGLISH[:100])
        crib_pos = list(range(10, 30))
        combos = crib.make_combos({"AZ": crib.ALPHABET})
        known = (encrypt_columnar(codes, 7, LAYOUTS[0], [3, 0, 6, 2, 5, 1, 4]), crib_pos,
                 crib.value_table(combos, [codes[p] for p in crib_pos]), len(combos), 7, LAYOUTS[0], (),
                 list(range(1, 13)), 2)
        launches, run = [], opencl.Context.run

        def record(context, kernel, arguments, items):
            launches.append((kernel, items))
            return run(context, kernel, arguments, items)
        speeds = dict(zip(gpu.PER_ITEM_CHOICES, (1.0, 3.0, 4.0, 2.0)))
        with tempfile.TemporaryDirectory() as folder:
            with unittest.mock.patch.object(gpu, "TUNING", os.path.join(folder, "gpu_tuning.json")):
                with unittest.mock.patch.object(gpu, "benchmark", side_effect=lambda _, size: speeds[size]) as bench:
                    for _ in range(2):                   # the second call reads the file
                        self.assertEqual(gpu.tuned_per_item("perm_score"), gpu.PER_ITEM_CHOICES[2])
                    self.assertEqual([call.args for call in bench.call_args_list],
                                     [("perm_score", size) for size in gpu.PER_ITEM_CHOICES])
                    with unittest.mock.patch.object(opencl.Context, "run", record):
                        self.assertEqual(gpu.best_order(codes, 7, LAYOUTS[0], model),
                                         perm.best_order(ENGLISH[:100], 7, LAYOUTS[0], model))
                        self.assertEqual(bench.call_count, len(gpu.PER_ITEM_CHOICES))
                        records, orders = gpu.crib_records(*known)          # its kernel is tuned on first use
                    self.assertEqual(bench.call_count, 2 * len(gpu.PER_ITEM_CHOICES))
                    expected = crib.native_records(*known)
                    self.assertTrue(expected[0])
                    self.assertEqual((sorted(records), orders), (sorted(expected[0]), expected[1]))
                    # 7! = 5,040 orders at the fastest size, 128 per work-item: 40 work-items
                    self.assertEqual(launches, [("perm_score", 40), ("crib_periodic", 40)])
        for kernel in ("perm_score", "crib_periodic"):
            self.assertGreater(gpu.benchmark(kernel, gpu.PER_ITEM_CHOICES[-1], repeats=1), 0)


if __name__ == "__main__":
    unittest.main()
