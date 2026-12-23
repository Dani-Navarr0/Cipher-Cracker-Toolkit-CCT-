"""Tests for the Two-Square tool (two_square.py) and its kind of the C engine
native/digraphic.c: the published examples, the C decryption against a small
Python reference, a planted ciphertext, bad input and every menu mode.
Run: python -m unittest tests.test_two_square"""
import builtins
import contextlib
import functools
import io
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
import session  # noqa: E402
import two_square as ts  # noqa: E402
from ngram_scoring import codes_to_text, load_ngram_scores, text_to_codes  # noqa: E402
from test_cipher_profile import PLAINTEXT  # noqa: E402

NATIVE = native.available()
PLAIN = codes_to_text(PLAINTEXT).replace("J", "I")
# American Cryptogram Association, Two-Square (horizontal): squares DIALOGUE and BIOGRAPHY
ACA = ("DIALOGUE", "BIOGRAPHY", "ANOTHERDIGRAPHICSETUPX", "IRRTEHMKGIMEQGRUNMMZSV")
# Wikipedia, Two-square cipher (vertical): squares EXAMPLE and KEYWORD without Q
WIKIPEDIA = ("EXAMPLE", "KEYWORD", "HELPMEOBIWANKENOBI", "HEDLXWSDJYANHOTKDG")


def run_scripted(module, answers):
    """module.run() with ``answers`` typed at its prompts; returns what it
    printed, prompts included, without colour codes."""
    feed = iter(answers)

    def fake_input(prompt=""):
        print(prompt, end="")
        return next(feed)
    with mock.patch.object(builtins, "input", fake_input), \
            contextlib.redirect_stdout(io.StringIO()) as printed:
        module.run()
    return re.sub(r"\033\[[0-9;?]*[A-Za-z]", "", printed.getvalue())


def reference_encrypt(plain, square1, square2, form):
    """Two-Square straight from the rule: the rectangle's other two corners."""
    out = ""
    for a, b in zip(plain[::2], plain[1::2]):
        row1, col1 = square1.index(a) // 5, square1.index(a) % 5
        row2, col2 = square2.index(b) // 5, square2.index(b) % 5
        if form in (1, 2):             # side by side: a stays in its column, b in its column
            one, two = square1[5 * row2 + col1], square2[5 * row1 + col2]
        else:                          # one above the other: each stays in its row
            one, two = square1[5 * row1 + col2], square2[5 * row2 + col1]
        out += two + one if form in (1, 4) else one + two
    return out


def random_square(rng, missing="J"):
    return "".join(rng.sample(ts.ALPHABETS[missing], 25))


def turned(square):
    """The square turned on its diagonal (rows become columns)."""
    return "".join(square[row * 5 + column] for column in range(5) for row in range(5))


class CipherTests(unittest.TestCase):
    def test_published_examples(self):
        for (key1, key2, plain, cipher), form, missing in ((ACA, 1, "J"), (WIKIPEDIA, 3, "Q")):
            square1, square2 = ts.make_square(key1, missing), ts.make_square(key2, missing)
            self.assertEqual(ts.encrypt(plain, square1, square2, form, missing), cipher)
            self.assertEqual(ts.decrypt(cipher, square1, square2, form, missing), plain)

    def test_every_form_matches_the_reference_and_decrypts(self):
        rng = random.Random(1)
        for form, missing in ((f, m) for f in ts.FORMS for m in "JQ"):
            plain = "".join(rng.choices(ts.ALPHABETS[missing], k=200))
            square1, square2 = random_square(rng, missing), random_square(rng, missing)
            cipher = ts.encrypt(plain, square1, square2, form, missing)
            self.assertEqual(cipher, reference_encrypt(plain, square1, square2, form))
            self.assertEqual(ts.decrypt(cipher, square1, square2, form, missing), plain)

    def test_a_horizontal_cipher_is_a_vertical_one_with_turned_squares(self):
        rng = random.Random(2)
        square1, square2 = random_square(rng), random_square(rng)
        for vertical, horizontal in ts.READINGS.values():
            self.assertEqual(ts.encrypt(PLAIN[:200], square1, square2, horizontal),
                             ts.encrypt(PLAIN[:200], turned(square1), turned(square2), vertical))

    def test_letters(self):
        self.assertEqual(ts.letters_of("Déjà vu, J!"), "DEIAVUI")
        self.assertEqual(ts.encrypt("ABC", ts.ALPHABETS["J"], ts.ALPHABETS["J"], 3),
                         ts.encrypt("ABCX", ts.ALPHABETS["J"], ts.ALPHABETS["J"], 3))
        with self.assertRaisesRegex(ValueError, "without Q"):
            ts.letters_of("QUIET", "Q")
        self.assertEqual((ts.missing_letter("ABJ"), ts.missing_letter("ABQ"), ts.missing_letter("AB")), ("Q", "J", "J"))
        with self.assertRaisesRegex(ValueError, "both J and Q"):
            ts.missing_letter("JQ")

    def test_keyword_form_finds_the_squares_again(self):
        rng = random.Random(3)
        square1, square2 = ts.make_square("MONARCHY"), ts.make_square("LIGHTHOUSE")
        for form, (horizontal, second_first, _) in ts.FORMS.items():
            cipher = ts.encrypt(PLAIN, square1, square2, form)
            columns = rng.sample(range(5), 5)      # an arrangement a search may end in
            found = ["".join((turned(square) if horizontal else square)[row * 5 + column]
                             for row in rng.sample(range(5), 5) for column in columns) for square in (square1, square2)]
            result = ts.keyword_form((0.0, second_first, *found, PLAIN), cipher)
            self.assertEqual((result[0], result[1].upper(), result[2].upper()), (form, square1, square2))
            self.assertGreaterEqual(result[3], ts.KEYWORD_ORDER)
        random_squares = random_square(rng), random_square(rng)
        cipher = ts.encrypt(PLAIN, *random_squares, 3)
        self.assertLess(ts.keyword_form((0.0, False, *random_squares, PLAIN), cipher)[3], ts.KEYWORD_ORDER)


class SearchCase(unittest.TestCase):
    """At most four worker processes, and seeded runs where the menus ask for random ones."""

    def setUp(self):
        import nihilist
        for patch in (mock.patch("compute.workers", lambda jobs=4: min(4, jobs)),
                      mock.patch.object(ts, "run_parallel", functools.partial(ts.run_parallel, seed=1)),
                      mock.patch.object(nihilist, "run_parallel", functools.partial(nihilist.run_parallel, seed=1))):
            patch.start()
            self.addCleanup(patch.stop)


@unittest.skipUnless(NATIVE, "native library not built")
class SearchTests(SearchCase):
    def test_c_decryption_and_fitness_match_python(self):
        import cipher_profile as cp
        from native import digraphic
        rng, model, fitness = random.Random(4), load_ngram_scores(), cp.fitness_function()
        for missing, alphabet in ts.ALPHABETS.items():
            text = "".join(rng.choices(alphabet, k=200))
            cipher = digraphic.make_cipher(digraphic.TWOSQUARE, [alphabet.index(ch) for ch in text], 25,
                                           [ord(ch) - 65 for ch in alphabet], model)
            for _ in range(10):
                squares = [rng.sample(range(25), 25) for _ in range(2)]
                score, plain = digraphic.score(cipher, squares)
                # a pair swap is its own inverse, so the reference encryption decrypts form 3
                expected = reference_encrypt(text, *("".join(alphabet[x] for x in square) for square in squares), 3)
                self.assertEqual("".join(alphabet[x] for x in plain), expected)
                self.assertAlmostEqual(score, fitness(text_to_codes(expected)), places=9)

    def test_annealing_returns_the_fitness_of_its_squares_and_repeats(self):
        cipher = ts.encrypt(PLAIN[:200], ts.make_square("WINTER"), ts.make_square("GARDEN"), 4)
        first = ts.solve(cipher, True, 20_000, seed=5)
        self.assertEqual(first, ts.solve(cipher, True, 20_000, seed=5))
        self.assertNotEqual(first, ts.solve(cipher, True, 20_000, seed=6))
        self.assertEqual(ts.decrypt(cipher, first[2], first[3], 4), first[4])
        import cipher_profile as cp
        self.assertAlmostEqual(first[0], cp.fitness_function()(text_to_codes(first[4])), places=9)

    def test_ctrl_c_keeps_the_best_squares(self):
        from native import digraphic
        cipher = ts.encrypt(PLAIN[:200], ts.make_square("WINTER"), ts.make_square("GARDEN"), 3)
        real, calls = native.function, []

        def interrupted(name, *signature):
            function = real(name, *signature)
            if name != "cct_dg_anneal":
                return function

            def step(*args):
                calls.append(name)
                if len(calls) > 1:
                    raise KeyboardInterrupt
                return function(*args)
            return step
        with mock.patch.object(digraphic.native, "function", interrupted), \
                contextlib.redirect_stdout(io.StringIO()):
            result = ts.solve(cipher, False, 10_000_000, seed=1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(ts.decrypt(cipher, result[2], result[3], 3), result[4])
        with mock.patch("concurrent.futures.wait", side_effect=KeyboardInterrupt), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            results = ts.run_parallel(cipher, (False,), 1000, 1, seed=1)
        self.assertIn("Interrupted", printed.getvalue())
        self.assertLessEqual(len(results), 1)

    def test_planted_text_is_solved_without_the_key(self):
        """ACA's form and squares on 600 letters: solved, and the form and both keyword squares named."""
        text = (PLAIN * 3)[:600]
        cipher = ts.encrypt(text, ts.make_square("DIALOGUE"), ts.make_square("BIOGRAPHY"), 1)
        with contextlib.redirect_stdout(io.StringIO()):
            results = ts.run_parallel(cipher, runs=4, iterations=500_000, seed=1)
        self.assertEqual(results[0][4], text)
        self.assertTrue(results[0][1])
        self.assertEqual(ts.keyword_form(results[0], cipher)[0], 1)


@unittest.skipUnless(NATIVE, "native library not built")
class MenuTests(SearchCase):
    def test_encrypt_and_decrypt(self):
        printed = run_scripted(ts, ["3", ACA[2], "", ACA[0], ACA[1], ""])
        self.assertIn(ACA[3], printed)
        printed = run_scripted(ts, ["2", ACA[3], "", ACA[0], ACA[1], ""])     # form not known: the best is shown
        self.assertIn(ACA[2], printed)
        self.assertIn("Form 1, horizontal", printed)
        printed = run_scripted(ts, ["2", WIKIPEDIA[3], "q", WIKIPEDIA[0], WIKIPEDIA[1], "3"])
        self.assertIn(WIKIPEDIA[2], printed)

    def test_solve(self):
        text = (PLAIN * 3)[:600]
        cipher = ts.encrypt(text, ts.make_square("EXAMPLE"), ts.make_square("KEYWORD"), 3)
        printed = run_scripted(ts, ["", cipher, "3", "500,000", "4"])
        self.assertIn(text, printed)
        self.assertIn("Form 3: vertical", printed)
        self.assertIn("runs agree", printed)

    def test_squares_are_shown_for_the_form_the_user_chose(self):
        """Random squares: any arrangement shown must decrypt the text in the chosen form."""
        rng, text = random.Random(6), (PLAIN * 3)[:600]
        for form in ts.FORMS:
            square1, square2 = random_square(rng), random_square(rng)
            cipher = ts.encrypt(text, square1, square2, form)
            second_first = next(reading for reading, forms in ts.READINGS.items() if form in forms)
            if ts.FORMS[form][0]:                        # as the search returns them: turned to vertical
                square1, square2 = turned(square1), turned(square2)
            found = [(220.0, second_first, square1, square2, text)]
            with mock.patch.object(ts, "run_parallel", lambda *a: found):
                printed = run_scripted(ts, ["1", cipher, str(form), "", ""])
            self.assertIn(f"for form {form} ", printed)
            shown = re.findall(r"^Square [12]: ([A-Z]{25})$", printed, re.M)
            self.assertEqual(ts.decrypt(cipher, *shown, form), text)

    def test_bad_input_gets_a_message(self):
        for answers, message in ((["9"], "Choose 1, 2 or 3"),
                                 (["1", ""], "at least 100 letters"),
                                 (["1", "JQ" * 40], "both J and Q"),
                                 (["2", "", ""], "at least two letters"),
                                 (["3", "QUIET", "Q"], "without Q"),
                                 (["3", "QUIET", "X"], "Answer Q")):
            self.assertIn(message, run_scripted(ts, answers))
        printed = run_scripted(ts, ["3", "HELLO", "", "ONE", "TWO", "7", "abc", "2"])
        self.assertEqual(printed.count("Enter a whole number from 1 to 4."), 2)
        self.assertTrue(session.asks_for_ciphertext("Enter ciphertext: "))


if __name__ == "__main__":
    unittest.main()
