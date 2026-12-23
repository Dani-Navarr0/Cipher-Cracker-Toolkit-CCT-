"""Tests for the Nihilist substitution tool (nihilist.py): the published
examples, number reading, the key constraints and column alignment against
small references, planted ciphertexts, bad input and every menu mode.
Run: python -m unittest tests.test_nihilist"""
import contextlib
import io
import itertools
import os
import random
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import native  # noqa: E402
import nihilist as nh  # noqa: E402
from ngram_scoring import codes_to_text, text_to_codes  # noqa: E402
from test_cipher_profile import PLAINTEXT  # noqa: E402
from test_two_square import SearchCase, run_scripted  # noqa: E402
from two_square import make_square  # noqa: E402

NATIVE = native.available()
PLAIN = codes_to_text(PLAINTEXT).replace("J", "I")
# American Cryptogram Association: 100-110 written 00-10
ACA = ("SIMPLE", "EASY", "THEEARLYBIRD", "65 55 32 75 43 65 26 08 44 34 54 79")
# Wikipedia, Nihilist cipher: three digits
WIKIPEDIA = ("ZEBRAS", "RUSSIAN", "DYNAMITEWINTERPALACE",
             "37 106 62 36 67 47 86 26 104 53 62 77 27 55 57 66 55 36 54 27")


def reference_sums(plain, square, key):
    """The cipher from its definition: two-digit coordinates, added as numbers."""
    number = {letter: 10 * (i // 5 + 1) + i % 5 + 1 for i, letter in enumerate(square)}
    return [number[letter] + number[key[i % len(key)]] for i, letter in enumerate(plain)]


def planted(length, period, seed):
    """(plaintext, square, key coordinates, ciphertext numbers) with a random square and key."""
    rng = random.Random(seed)
    square = "".join(rng.sample(nh.ALPHABET, 25))
    start = rng.randrange(max(1, len(PLAIN) - length))
    plain, key = PLAIN[start:start + length], "".join(rng.choices(nh.ALPHABET, k=period))
    return plain, square, nh.coordinates(key, square), reference_sums(plain, square, key)


class CipherTests(unittest.TestCase):
    def test_published_examples(self):
        for (word, key, plain, cipher), three in ((ACA, False), (WIKIPEDIA, True)):
            square = make_square(word)
            key = nh.read_key(key, square)
            self.assertEqual(nh.encrypt(plain, square, key, three), cipher)
            self.assertEqual(nh.decrypt(cipher, square, key), plain)
            self.assertEqual(nh.decrypt(cipher.replace(" ", ""), square, key), plain)      # without separators
        self.assertEqual(nh.written(nh.read_key("EASY", make_square("SIMPLE"))), "21 22 11 54")

    def test_encryption_matches_the_reference(self):
        rng = random.Random(1)
        for seed in range(20):
            plain, square, key, sums = planted(120, rng.randrange(1, 12), seed)
            for three in (False, True):
                cipher = nh.encrypt(plain, square, key, three)
                self.assertEqual(nh.read_numbers(cipher), sums)
                self.assertEqual(nh.read_numbers(cipher.replace(" ", "")), sums)
                self.assertEqual(nh.decrypt(cipher, square, key), plain)

    def test_every_sum_splits_into_its_digits(self):
        cells = list(itertools.product(range(5), repeat=2))
        for (r, c), (k, d) in itertools.product(cells, repeat=2):
            self.assertEqual(nh.SUMS[10 * (r + 1) + c + 1 + 10 * (k + 1) + d + 1], (r + k, c + d))

    def test_reading_numbers(self):
        self.assertEqual(nh.read_numbers("65, 8;00/10 110-100"), [65, 108, 100, 110, 110, 100])
        self.assertEqual(nh.read_numbers("65553 27543"), [65, 55, 32, 75, 43])               # groups of five
        self.assertEqual(nh.read_numbers("6 5 5 5"), [65, 55])                               # single digits
        self.assertEqual(nh.read_numbers("3710662"), [37, 106, 62])
        self.assertEqual(nh.read_numbers("065 055 108 065"), [65, 55, 108, 65])              # padded to three digits
        for text, message in (("abc", "no numbers"), ("65 21 33", "21 is not a sum"), ("655", "is not a sum")):
            with self.assertRaisesRegex(ValueError, message):
                nh.read_numbers(text)

    def test_digits_in_a_row_have_one_reading(self):
        """Every text of up to four sums out of ones that could be misread, in pairs and in three digits."""
        for length in range(1, 5):
            for sums in itertools.product((22, 24, 42, 80, 100, 102, 110), repeat=length):
                for digits in ("".join(f"{s % 100:02d}" for s in sums), "".join(map(str, sums))):
                    self.assertEqual(nh.read_numbers(digits), list(sums))

    def test_a_key_that_does_not_fit(self):
        with self.assertRaisesRegex(ValueError, r"number 1 \(22\) minus its key coordinate 55"):
            nh.subtract([22, 65], [(4, 4)])
        square = make_square("SIMPLE")
        self.assertEqual(nh.read_key("21 22 11 54", square), nh.read_key("EASY", square))
        for key in ("16 22", "123", "", "?"):
            with self.assertRaises(ValueError):
                nh.read_key(key, square)


class ConstraintTests(unittest.TestCase):
    def test_key_choices_are_the_coordinates_that_fit(self):
        for seed in range(10):
            _, _, key, sums = planted(60, 6, seed)
            for period in (4, 6, 9):
                expected = [[(k, d) for k in range(5) for d in range(5)
                             if all(0 <= nh.SUMS[s][0] - k < 5 and 0 <= nh.SUMS[s][1] - d < 5
                                    for s in sums[place::period])] for place in range(period)]
                self.assertEqual(nh.key_choices(sums, period), expected if all(expected) else None)
            self.assertTrue(all(k in choices for k, choices in zip(key, nh.key_choices(sums, 6))))
        self.assertIsNone(nh.key_choices(sums, 61))

    def test_alignment_reaches_the_best_coincidence(self):
        """Against every allowed key (up to a move of the whole square)."""
        for seed in range(6):
            _, _, _, sums = planted(40, 4, seed)
            value = {}
            for key in itertools.product(*nh.key_choices(sums, 4)):
                cells = nh.subtract(sums, key)
                value[key] = sum(cells.count(cell) ** 2 for cell in range(25))
            found = nh.align(sums, 4, random.Random(seed))
            self.assertEqual(value[tuple(found[0])], max(value.values()))

    def test_shortest_key(self):
        a, b = (0, 1), (2, 3)
        self.assertEqual(nh.shortest([a, b, a, b]), [a, b])
        self.assertEqual(nh.shortest([a, b, a]), [a, b, a])


@unittest.skipUnless(NATIVE, "native library not built")
class SearchTests(SearchCase):
    def test_solve_recovers_text_key_and_square(self):
        for period, seed in ((5, 1), (8, 2), (12, 3)):
            plain, square, key, sums = planted(200, period, seed)
            fitness, found, coordinates, letters, text = nh.solve(sums, period, 100_000, seed=1)
            self.assertEqual((text, found, coordinates), (plain, period, key))
            self.assertTrue(all(a == b for a, b in zip(letters, square) if a.isupper()))
            self.assertEqual(sorted(letters.upper()), sorted(nh.ALPHABET))
            import cipher_profile as cp
            self.assertAlmostEqual(fitness, cp.fitness_function()(text_to_codes(text)), places=9)
        self.assertEqual(nh.solve(sums, 12, 5_000, seed=7), nh.solve(sums, 12, 5_000, seed=7))
        self.assertIsNone(nh.solve(sums, 11, 5_000, seed=7))         # ruled out by the numbers

    def test_a_multiple_of_the_period_gives_the_shortest_key(self):
        plain, _, key, sums = planted(200, 5, 1)
        _, period, found, _, text = nh.solve(sums, 10, 100_000, seed=1)
        self.assertEqual((text, period, found), (plain, 5, key))

    def test_the_solution_corrects_key_coordinates(self):
        """Without the recheck of the key coordinates these two texts come out wrong."""
        for seed in (5, 15):
            plain, _, _, sums = planted(120, 12, seed)
            self.assertEqual(nh.solve(sums, 12, 100_000, seed=1)[4], plain)

    def test_j_is_moved_off_the_cells_the_text_uses(self):
        from native import substitution
        from ngram_scoring import default_ngram_path, load_ngram_scores
        cells = [0, 5, 6, 7] * 10                  # cell 0 first
        cipher = substitution.make_cipher(cells, 25, [40], load_ngram_scores(default_ngram_path()))
        letters = list(range(26))
        letters[5], letters[9] = 9, 5              # J on a used cell
        letters = nh._without_j(substitution, cipher, letters)[1]
        self.assertNotIn(9, [letters[cell] for cell in cells])

    def test_ctrl_c_leaves_out_the_other_alignments(self):
        from native import substitution
        _, _, _, sums = planted(60, 8, 3)
        real, calls = substitution._fn, []

        def interrupted(name, *signature):
            function = real(name, *signature)
            if name != "cct_sub_anneal":
                return function

            def step(*args):
                calls.append(name)
                if len(calls) == 2:
                    raise KeyboardInterrupt
                return function(*args)
            return step
        keys = nh.align(sums, 8, random.Random(1))
        self.assertGreater(len(keys), 1)
        with mock.patch.object(substitution, "_fn", interrupted), mock.patch.object(nh, "align", lambda *a: keys), \
                mock.patch.object(nh, "key_choices", lambda numbers, period: [[place] for place in keys[0]]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNotNone(nh.solve(sums, 8, 5_000_000, seed=1))
        self.assertEqual(len(calls), 2)

    def test_results_come_best_first(self):
        _, _, _, sums = planted(45, 6, 4)
        with contextlib.redirect_stdout(io.StringIO()):
            results = nh.run_parallel(sums, (6, 12, 18), 5_000, 3, seed=1)
        self.assertEqual([r[0] for r in results], sorted((r[0] for r in results), reverse=True))

    def test_period_is_found(self):
        plain, _, key, sums = planted(200, 7, 4)
        with contextlib.redirect_stdout(io.StringIO()):
            results = nh.run_parallel(sums, runs=2, steps=100_000, seed=1)
        self.assertEqual((results[0][1], results[0][2]), (7, key))
        # letters that occur once or twice (V in CANVAS) can come out wrong
        self.assertLessEqual(sum(a != b for a, b in zip(results[0][4], plain)), 3)


@unittest.skipUnless(NATIVE, "native library not built")
class MenuTests(SearchCase):
    def test_encrypt_and_decrypt(self):
        self.assertIn(ACA[3], run_scripted(nh, ["3", ACA[2], ACA[0], ACA[1], ""]))
        self.assertIn(WIKIPEDIA[3], run_scripted(nh, ["3", WIKIPEDIA[2], WIKIPEDIA[0], WIKIPEDIA[1], "3"]))
        self.assertIn(ACA[2], run_scripted(nh, ["2", ACA[3], ACA[0], "21 22 11 54"]))
        self.assertIn(WIKIPEDIA[2], run_scripted(nh, ["2", WIKIPEDIA[3], WIKIPEDIA[0], WIKIPEDIA[1]]))

    def test_solve(self):
        square = make_square("SIMPLE")
        cipher = nh.encrypt(PLAIN[:200], square, nh.read_key("WINTER", square))
        printed = run_scripted(nh, ["", cipher, "", "100,000", "2"])
        self.assertIn("Periods the numbers allow: 6, 12, 18", printed)
        self.assertIn("Key: WINTER = ", printed)
        self.assertIn(PLAIN[:200], printed)
        self.assertIn("runs agree", printed)
        self.assertNotIn("Under 100 numbers", printed)

    def test_periods_are_listed_best_first(self):
        square = nh.ALPHABET
        made = [(220.0, 7, [(0, 0)], square, "A" * 40),
                *((130.0 - p, p, [(0, 0)], square, "B" * 40) for p in (3, 4, 5, 6, 8)),
                (90.0, 7, [(0, 0)], square, "C" * 40)]
        with mock.patch.object(nh, "run_parallel", lambda *a, **k: made):
            printed = run_scripted(nh, ["1", "66 " * 40, "", "", ""])
        self.assertEqual(re.findall(r"period (\d+): ", printed), ["7", "3", "4", "5", "6"])
        self.assertIn("Under 100 numbers", printed)

    def test_bad_input_gets_a_message(self):
        _, _, _, sums = planted(100, 9, 5)
        numbers = " ".join(map(str, sums))
        for answers, message in ((["x"], "Choose 1, 2 or 3"),
                                 (["1", ""], "no numbers"),
                                 (["1", "HELLO"], "no numbers"),
                                 (["1", "65 21"], "21 is not a sum"),
                                 (["1", ACA[3]], "at least 40 numbers"),
                                 (["1", numbers, "0-4"], "Enter a period from 1 to 50"),
                                 (["1", numbers, "a"], "Enter a period from 1 to 50"),
                                 (["1", numbers, "2"], "rule out every period from 2 to 2"),
                                 (["2", ACA[3], ACA[0], "HARD"], "The key does not fit"),
                                 (["2", ACA[3], ACA[0], ""], "at least one letter"),
                                 (["3", "123", ACA[0]], "no letters to encrypt")):
            self.assertIn(message, run_scripted(nh, answers))


if __name__ == "__main__":
    unittest.main()
