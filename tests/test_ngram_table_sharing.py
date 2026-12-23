"""N-gram tables shared between processes (ngram_scoring._shared_table): the
mapped table equals the model file, several processes may create it at once,
and an unusable cache folder only costs memory. Small models in a temporary
N-grams folder; the scoring test uses the default model."""
import ctypes
import gzip
import hashlib
import os
import pickle
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import native  # noqa: E402
import ngram_scoring as ns  # noqa: E402

LOADER = """
import hashlib, os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import ngram_scoring as ns
folder = Path(sys.argv[2])
ns.NGRAM_DIRECTORY, ns.CACHE_DIRECTORY, ns.SHARED_TABLE_BYTES = folder, folder / ".cache", 1
model = ns.load_ngram_scores(folder / sys.argv[3])
print("ready", flush=True)
while not (folder / "go").exists():
    time.sleep(0.001)
scores = model.scores
print(type(scores).__name__, hashlib.sha1(scores).hexdigest(), flush=True)
sys.stdin.read()                 # keep the table mapped until the test has read every line
"""


def write_gz(path, table):
    with gzip.open(path, "wb", compresslevel=1) as handle:
        handle.write(table)


class TableCacheTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.addCleanup(ns._load_model_data.cache_clear)          # unmaps the tables before the folder goes
        self.root = Path(folder.name).resolve()
        self.models, self.cache = self.root / "N-grams", self.root / "N-grams" / ".cache"
        self.models.mkdir()
        for name, value in (("NGRAM_DIRECTORY", self.models), ("CACHE_DIRECTORY", self.cache),
                            ("SHARED_TABLE_BYTES", 1)):
            patch = mock.patch.object(ns, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.table = random.Random(5).randbytes(26 ** 2)

    def load(self, path):
        ns._load_model_data.cache_clear()
        return ns.load_ngram_scores(path).scores

    def files(self, pattern="*"):
        return sorted(path.name for path in self.cache.glob(pattern)) if self.cache.is_dir() else []

    def test_compressed_model_is_mapped_from_the_cache(self):
        path = self.models / "2-grams_test.gz"
        write_gz(path, self.table)
        scores = self.load(path)
        self.assertIsInstance(scores, memoryview)
        self.assertTrue(scores.readonly)                          # writing would give a process its own pages
        self.assertEqual(bytes(scores), self.table)
        self.assertEqual((scores[7], len(scores)), (self.table[7], 26 ** 2))
        stat = path.stat()
        self.assertEqual(self.files(), [f"{path.name}.{stat.st_size}.{stat.st_mtime_ns}.bin"])
        with mock.patch.object(ns.gzip, "open", side_effect=AssertionError("unpacked again")):
            self.assertEqual(bytes(self.load(path)), self.table)

    def test_text_model_is_mapped_and_equals_the_parsed_file(self):
        path = self.models / "2-grams_test.txt"
        path.write_text("TH 250\nHE 240\nAA 1\n", encoding="ascii")
        scores = self.load(path)
        self.assertIsInstance(scores, memoryview)
        self.assertEqual(bytes(scores), bytes(ns._parse_text_model(path, 2)))
        self.assertEqual((scores[19 * 26 + 7], scores[7 * 26 + 4], scores[0], sum(scores)), (250, 240, 1, 491))

    def test_small_and_outside_compressed_models_stay_out_of_the_cache(self):
        outside = self.root / "2-grams_outside.gz"
        write_gz(outside, self.table)
        small = self.models / "2-grams_small.gz"
        write_gz(small, self.table)
        self.assertEqual(self.load(outside), self.table)
        with mock.patch.object(ns, "SHARED_TABLE_BYTES", 26 ** 2 + 1):
            scores = self.load(small)
        self.assertIsInstance(scores, bytes)
        self.assertEqual(scores, self.table)
        self.assertEqual(self.files(), [])

    def test_wrong_size_is_refused_and_leaves_nothing(self):
        path = self.models / "2-grams_short.gz"
        write_gz(path, self.table[:-1])
        with self.assertRaisesRegex(ValueError, "Expected 676 binary scores for 2-grams in .*, found 675"):
            self.load(path)
        self.assertEqual(self.files(), [])

    def test_changed_model_replaces_its_table_even_when_the_old_one_is_in_use(self):
        path = self.models / "2-grams_test.gz"
        write_gz(path, self.table)
        old = self.load(path)                                     # stays mapped: Windows cannot delete its file
        newer = self.table[::-1]
        write_gz(path, newer)
        os.utime(path, ns=(1, 1))
        scores = self.load(path)
        self.assertIsInstance(scores, memoryview)
        self.assertEqual((bytes(scores), bytes(old)), (newer, self.table))
        self.assertEqual(self.files("*.tmp"), [])
        del old, scores
        self.load(path)

    def test_damaged_table_is_rebuilt_and_left_overs_are_removed(self):
        path = self.models / "2-grams_test.gz"
        write_gz(path, self.table)
        stat = path.stat()
        self.cache.mkdir()
        (self.cache / f"{path.name}.{stat.st_size}.{stat.st_mtime_ns}.bin").write_bytes(b"cut short")
        left_over, recent = (self.cache / f"{path.name}.{name}.tmp" for name in ("left", "recent"))
        left_over.write_bytes(b"x")
        recent.write_bytes(b"x")
        os.utime(left_over, (1, 1))
        self.assertEqual(bytes(self.load(path)), self.table)
        self.assertEqual(self.files("*.tmp"), [recent.name])      # another process may still be writing it

    def test_left_overs_are_removed_when_the_table_is_already_there(self):
        """What could not be deleted when the table was made (another process had it
        mapped, or was stopped while writing) goes the next time the model loads."""
        path = self.models / "2-grams_test.gz"
        write_gz(path, self.table)
        self.load(path)
        current = self.files()
        old = self.cache / f"{path.name}.1.1.bin"
        left_over = self.cache / f"{path.name}.stopped.tmp"
        for file in (old, left_over):
            file.write_bytes(b"x")
            os.utime(file, (1, 1))
        self.assertEqual(bytes(self.load(path)), self.table)
        self.assertEqual(self.files(), current)

    def test_unusable_cache_folder_falls_back_to_memory(self):
        self.cache.write_bytes(b"a file where the folder should be")
        compressed, text = self.models / "2-grams_test.gz", self.models / "2-grams_test.txt"
        write_gz(compressed, self.table)
        text.write_text("TH 250\n", encoding="ascii")
        scores = self.load(compressed)
        self.assertIsInstance(scores, bytes)
        self.assertEqual(scores, self.table)
        scores = self.load(text)
        self.assertIsInstance(scores, bytearray)
        self.assertEqual((scores[19 * 26 + 7], sum(scores)), (250, 250))

    def test_table_that_cannot_be_moved_into_place_uses_the_one_that_is_there(self):
        path = self.models / "2-grams_test.gz"
        write_gz(path, self.table)
        stat = path.stat()
        target = self.cache / f"{path.name}.{stat.st_size}.{stat.st_mtime_ns}.bin"

        def refuse(source, destination):                          # another process was first and has it mapped
            target.write_bytes(self.table)
            raise PermissionError(5, "Access is denied")
        with mock.patch.object(ns.os, "replace", side_effect=refuse):
            scores = self.load(path)
        self.assertIsInstance(scores, memoryview)
        self.assertEqual(bytes(scores), self.table)
        self.assertEqual(self.files(), [target.name])

    def test_processes_creating_the_table_at_once(self):
        table = random.Random(6).randbytes(26 ** 4)
        write_gz(self.models / "4-grams_test.gz", table)
        workers = [subprocess.Popen([sys.executable, "-c", LOADER, SCRIPTS, str(self.models), "4-grams_test.gz"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(4)]
        try:
            for worker in workers:
                self.assertEqual(worker.stdout.readline().strip(), "ready")
            (self.models / "go").touch()
            found = [worker.stdout.readline().split() for worker in workers]
        finally:
            for worker in workers:
                worker.communicate()
        self.assertEqual({digest for _, digest in found}, {hashlib.sha1(table).hexdigest()})
        self.assertIn("memoryview", {kind for kind, _ in found})
        self.assertEqual((len(self.files("*.bin")), self.files("*.tmp")), (1, []))


class SharedTableScoringTests(unittest.TestCase):
    def test_model_stays_small_to_pickle(self):
        model = ns.load_ngram_scores(ns.DEFAULT_NGRAM_PATH)
        self.assertEqual(len(model.scores), 26 ** 5)
        copy = pickle.loads(pickle.dumps(model))
        self.assertIs(copy.scores, model.scores)
        self.assertLess(len(pickle.dumps(model)), 1000)

    @unittest.skipUnless(native.available(), "native library not built")
    def test_every_kind_of_table_scores_the_same(self):
        import autoclave
        from annealing import Fitness
        from native import fast, perm
        model = ns.load_ngram_scores(ns.DEFAULT_NGRAM_PATH)
        text = ns.text_to_codes("THE LIGHTHOUSE KEEPER CLIMBED THE STAIRS EVERY EVENING AND LIT THE GREAT LAMP") * 2
        reference = sum(model.scores[sum(c * 26 ** (4 - k) for k, c in enumerate(text[at:at + 5]))]
                        for at in range(len(text) - 4))
        order = [3, 0, 4, 1, 2]
        results = []
        for table in (model.scores, bytes(model.scores), bytearray(model.scores), memoryview(bytes(model.scores))):
            other = mock.Mock(size=5, scores=table)
            self.assertEqual(ns.ngram_total(text, table, 5), reference)
            self.assertEqual(fast._scores_pointer(table).value, ctypes.addressof(native.scores_u8(table)))
            results.append((perm.order_total(text, 5, "write_rows_read_cols", other, order),
                            autoclave.solve_primer(text, 3, "plaintext", "vigenere", Fitness(other), rounds=1)))
            if table is not model.scores:
                native._table_cache.pop(id(table))                # test copies need not stay alive
        self.assertEqual(results.count(results[0]), len(results))

    def test_only_buffers_have_a_table_address(self):
        table = bytes(range(200))
        address = native.table_address(table)
        self.assertEqual(ctypes.string_at(address, len(table)), table)
        self.assertEqual(native.table_address(table), address)
        native._table_cache.pop(id(table))
        with self.assertRaises(TypeError):
            native.table_address([1, 2, 3])


if __name__ == "__main__":
    unittest.main()
