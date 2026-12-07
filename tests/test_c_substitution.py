"""Tests for the symbol substitution engine (native/substitution.c) and tool 13.
Run: python -m unittest tests.test_c_substitution"""
import contextlib
import io
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import native  # noqa: E402
import ngram_scoring as ns  # noqa: E402
from annealing import Fitness, letter_entropy  # noqa: E402
from test_cipher_profile import PLAINTEXT  # noqa: E402

NATIVE = native.available()


def reference_fitness(letters, ends, model, weight=0.5, fixed_letters=None):
    """What the engine must return: the n-gram total of the windows inside each
    segment / their number, x entropy^weight (of fixed_letters when given)."""
    starts = [0] + list(ends[:-1])
    total = sum(ns.ngram_total(letters[a:b], model.scores, model.size) for a, b in zip(starts, ends))
    count = sum(max(0, b - a - model.size + 1) for a, b in zip(starts, ends))
    factor = letter_entropy(fixed_letters if fixed_letters is not None else letters) ** weight
    return total / count * factor


@unittest.skipUnless(NATIVE, "native library not built")
class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = ns.load_ngram_scores()

    def planted(self, n=300, seed=3):
        rng = random.Random(seed)
        sigma = rng.sample(range(26), 26)               # plaintext letter -> symbol code
        codes = bytes(sigma[p] for p in PLAINTEXT[:n])
        inverse = [0] * 26
        for p, s in enumerate(sigma):
            inverse[s] = p
        return codes, inverse

    def test_fitness_equals_reference(self):
        from native import substitution as sub
        codes, inverse = self.planted()
        plain = PLAINTEXT[:300]
        one = sub.make_cipher(codes, 26, [300], self.model)
        self.assertEqual(sub.score(one, inverse), (Fitness(self.model, 0.5, fixed_letters=codes)(plain), plain))
        segments = sub.make_cipher(codes, 26, [37, 37, 150, 300], self.model)   # an empty segment too
        self.assertEqual(sub.score(segments, inverse)[0],
                         reference_fitness(plain, [37, 37, 150, 300], self.model, fixed_letters=codes))
        rng = random.Random(5)
        key = [rng.randrange(26) for _ in range(26)]
        homophonic = sub.make_cipher(codes, 26, [100, 300], self.model, weight=0.7, homophonic=True)
        letters = bytes(key[c] for c in codes)
        self.assertEqual(sub.score(homophonic, key), (reference_fitness(letters, [100, 300], self.model, 0.7), letters))

    def test_solves_a_mixed_symbol_alphabet(self):
        """Digits, letters and a sign as one cipher alphabet (codes 0-25)."""
        import simulated_annealing as tool13
        import symbols as sy
        rng = random.Random(8)
        cipher_alphabet = rng.sample("0123456789abcdefghijklmnop+", 26)
        text = "".join(cipher_alphabet[p] for p in PLAINTEXT[:250])
        tokens = sy.tokenize_many([text], digits="chars")
        fitness, key = tool13.solve(tokens, self.model, steps=400_000, seed=4)
        self.assertEqual(tool13.decrypt(tokens, key)[0], ns.codes_to_text(PLAINTEXT[:250]))

    def test_solves_a_homophonic_cipher(self):
        from native import substitution as sub
        rng = random.Random(9)
        homophones = {4: 4, 0: 3, 19: 3, 14: 3, 8: 2, 13: 2, 18: 2, 7: 2, 17: 2}    # E A T O I N S H R
        symbols_of, code = {}, 0
        for letter in range(26):
            symbols_of[letter] = list(range(code, code + homophones.get(letter, 1)))
            code += homophones.get(letter, 1)
        plain = PLAINTEXT[:400]
        codes = bytes(rng.choice(symbols_of[p]) for p in plain)
        cipher = sub.make_cipher(codes, code, [len(codes)], self.model, homophonic=True)
        _, key = sub.anneal(cipher, [rng.randrange(26) for _ in range(code)], 2_000_000, seed=1)
        out = sub.score(cipher, key)[1]
        self.assertGreaterEqual(sum(a == b for a, b in zip(out, plain)) / len(plain), 0.97)

    def test_chunked_runs_are_resumable_and_ctrl_c_keeps_the_best(self):
        from native import substitution as sub
        codes, _ = self.planted(200)
        cipher = sub.make_cipher(codes, 26, [200], self.model)
        start = random.Random(2).sample(range(26), 26)
        one = sub.anneal(cipher, start, 30_000, seed=77)
        reports = []
        many = sub.anneal(cipher, start, 30_000, seed=77, chunk=7_000,
                          report=lambda step, temp, best, key: reports.append(step))
        self.assertEqual(one, many)
        self.assertEqual(reports, [7_000, 14_000, 21_000, 28_000, 30_000])

        def stop(step, temp, best, key):
            raise KeyboardInterrupt
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            score, key = sub.anneal(cipher, start, 1_000_000, seed=3, chunk=5_000, report=stop)
        self.assertIn("interrupted", printed.getvalue())
        self.assertEqual(sorted(key), list(range(26)))
        self.assertAlmostEqual(score, sub.score(cipher, key)[0], places=9)

    def test_rejects_bad_input(self):
        from native import substitution as sub
        codes, _ = self.planted(50)
        for call in (lambda: sub.make_cipher(codes, 27, [50], self.model),               # simple, > 26 symbols
                     lambda: sub.make_cipher(codes, 10, [50], self.model),               # code above the alphabet
                     lambda: sub.make_cipher(codes, 26, [30, 20], self.model),           # decreasing ends
                     lambda: sub.make_cipher(codes, 26, [40], self.model),               # last end != length
                     lambda: sub.make_cipher(codes, 300, [50], self.model, homophonic=True)):
            with self.assertRaises(ValueError):
                call()
        cipher = sub.make_cipher(codes, 26, [50], self.model)
        cipher.nseg = 0                                                                  # the C guard
        with self.assertRaises(ValueError):
            sub.anneal(cipher, list(range(26)), 10)

    def test_tool13_default_entropy_weight_per_key_type(self):
        """Simple keys keep weight 0.5 (a constant factor, fitness as before);
        homophonic keys use 1.5 (stops symbols piling onto frequent letters)."""
        import simulated_annealing as tool13
        import symbols as sy
        tokens = sy.tokenize_many(["abcab cabbd", "dcba"])
        letters = lambda key: bytes(key[c] for t in tokens for c in t.codes)
        fitness, key = tool13.solve(tokens, self.model, homophonic=True, steps=2_000, seed=1)
        self.assertEqual(fitness, reference_fitness(letters(key), [10, 14], self.model, tool13.HOMOPHONIC_WEIGHT))
        fitness, key = tool13.solve(tokens, self.model, homophonic=False, steps=2_000, seed=1)
        self.assertEqual(fitness, reference_fitness(letters(key), [10, 14], self.model, tool13.SIMPLE_WEIGHT,
                                                    fixed_letters=b"".join(t.codes for t in tokens)))

    def test_tool13_joint_solve_of_several_texts(self):
        """Three short texts with one key solved together; the per-text fitness
        never counts n-grams across texts."""
        import simulated_annealing as tool13
        import symbols as sy
        rng = random.Random(12)
        cipher_alphabet = rng.sample("abcdefghijklmnopqrstuvwxyz", 26)
        plain = ns.codes_to_text(PLAINTEXT)
        pieces = [plain[0:90], plain[90:180], plain[180:270]]
        texts = ["".join(cipher_alphabet[ord(ch) - 65] for ch in piece) for piece in pieces]
        tokens = sy.tokenize_many(texts)
        fitness, key = tool13.solve(tokens, self.model, steps=600_000, seed=6)
        self.assertEqual(tool13.decrypt(tokens, key), pieces)
        letters = bytes(key[c] for t in tokens for c in t.codes)
        self.assertEqual(fitness, reference_fitness(letters, [90, 180, 270], self.model,
                                                    fixed_letters=b"".join(t.codes for t in tokens)))


if __name__ == "__main__":
    unittest.main()
