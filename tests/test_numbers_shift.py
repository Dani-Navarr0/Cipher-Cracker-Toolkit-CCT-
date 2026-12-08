"""Tests for tools 11 (Caesar) and 12 (Affine): numbers read as letter
positions, and the letter modes giving the same results as before.
Run: python -m unittest tests.test_numbers_shift"""
import builtins
import contextlib
import io
import math
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import affine  # noqa: E402
import caesar  # noqa: E402
import native  # noqa: E402
import ngram_scoring as ns  # noqa: E402

NATIVE = native.available()
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
NO_W = ALPHABET.replace("W", "")
PLAIN = ("IT WAS THE BEST OF TIMES AND THE WORST OF TIMES AND NOBODY IN THE SMALL TOWN BY THE RIVER KNEW WHAT "
         "WOULD HAPPEN NEXT THE OLD FERRYMAN SAID THAT THE WATER HAD BEEN RISING FOR THREE DAYS")
PLAIN_NO_W = ("EVERY MORNING THE OLD FARMER TOOK HIS LAZY DOG TO THE MARKET IN THE VALLEY AND SOLD EGGS AND FRESH "
              "BREAD TO THE PEOPLE OF THE CITY BY THE RIVER")


def encode(plain, number_of, separator="."):
    """Each letter as its number, letters of a word joined by ``separator``, words by spaces."""
    return " ".join(separator.join(str(number_of(letter)) for letter in word) for word in plain.split())


@contextlib.contextmanager
def english_session():
    """The session language set to English for the block (restored after)."""
    saved = os.environ.pop(ns.LANGUAGE_ENV, None)
    try:
        yield
    finally:
        if saved is None:
            os.environ.pop(ns.LANGUAGE_ENV, None)
        else:
            os.environ[ns.LANGUAGE_ENV] = saved


def run_scripted(module, answers):
    """module.run() with ``answers`` typed at its prompts; returns what it
    printed, prompts included, without colour codes."""
    feed = iter(answers)
    original = builtins.input

    def fake_input(prompt=""):
        print(prompt, end="")
        return next(feed)
    builtins.input = fake_input
    try:
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            module.run()
    finally:
        builtins.input = original
    return re.sub(r"\033\[[0-9;?]*[A-Za-z]", "", printed.getvalue())


# ---- the letter modes as they were before the numbers work (per-character loops)

def reference_ioc(text):
    letters = [char for char in text.upper() if char.isalpha()]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = {}
    for char in letters:
        counts[char] = counts.get(char, 0) + 1
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def reference_caesar_decipher(ciphertext, shift, alphabet):
    out = []
    for char in ciphertext:
        if char in alphabet:
            out.append(alphabet[(alphabet.index(char) - shift + len(alphabet)) % len(alphabet)].lower())
        else:
            out.append(char.lower())
    return "".join(out)


def reference_brute_force_caesar(ciphertext, alphabet, model):
    results = []
    for shift in range(len(alphabet)):
        text = reference_caesar_decipher(ciphertext, shift, alphabet)
        results.append({'shift': shift, 'text': text, 'ioc': reference_ioc(text),
                        'bigram_score': ns.score_text(text, model)})
    results.sort(key=lambda x: (x['bigram_score'], -x['ioc']))
    return results


def reference_decrypt_affine(ciphertext, a, b, alphabet_str):
    alphabet = "".join(dict.fromkeys(alphabet_str.upper()))
    index = {char: i for i, char in enumerate(alphabet)}
    try:
        inverse = pow(a, -1, len(alphabet))
    except ValueError:
        return ""
    out = []
    for char in ciphertext:
        if char.upper() in index:
            plain = alphabet[(inverse * (index[char.upper()] - b)) % len(alphabet)]
            out.append(plain.lower() if char.islower() else plain)
        else:
            out.append(char)
    return "".join(out)


def reference_brute_force_affine(ciphertext, alphabet_str, model):
    m = len("".join(dict.fromkeys(alphabet_str.upper())))
    results = []
    for a in (a for a in range(1, m) if math.gcd(a, m) == 1):
        for b in range(m):
            pt = reference_decrypt_affine(ciphertext, a, b, alphabet_str)
            if pt:
                results.append({'a': a, 'b': b, 'alphabet': alphabet_str, 'plaintext': pt,
                                'ioc': reference_ioc(pt), 'score': ns.score_text(pt, model)})
    results.sort(key=lambda x: x['score'])
    return results


class ReadingTests(unittest.TestCase):
    """No scoring: which texts read as numbers, and how readings are described and laid over."""

    def test_reads_as_numbers(self):
        self.assertTrue(caesar.reads_as_numbers("4. 7. 24. 11. 7."))
        self.assertTrue(caesar.reads_as_numbers("5.7.20.5 : R. 1m16 : 25.1.7.8e23l16.5"))
        self.assertFalse(caesar.reads_as_numbers("WKH GRJ 7 PHWV"))      # one clear number in a letter text
        self.assertFalse(caesar.reads_as_numbers("ATTACK AT DAWN"))
        self.assertFalse(caesar.reads_as_numbers("N 1rc 175t6e 4 p 87f5c"))   # digits inside a mixed alphabet

    def test_review_fixes(self):
        """Zero-padded pairs read as numbers; dingbat digits do not crash the numbers mode."""
        self.assertTrue(caesar.reads_as_numbers("0805121215 2315181204"))
        self.assertFalse(caesar.reads_as_numbers("WKH 1893 TXLFN"))
        with contextlib.redirect_stdout(io.StringIO()):
            caesar.solve_numbers("➀➁ ➂ 13 5 5 20")

    def test_number_tokens(self):
        self.assertEqual(caesar.number_tokens("0805121215").symbols, ("08", "05", "12", "12", "15"))
        self.assertEqual(caesar.number_tokens("4-7-24").symbols, ("4", "7", "24"))
        self.assertEqual(caesar.number_tokens("a175t").symbols, ("A", "175", "T"))   # asked for: runs are numbers

    def test_describe_reading(self):
        self.assertEqual(caesar.describe_reading("A-Z", ALPHABET, 1, 25), "A-Z, forward: A=1 B=2 C=3")
        self.assertEqual(caesar.describe_reading("A-Z", ALPHABET, 1, 0, low=0), "A-Z, forward: A=0 B=1 C=2")
        self.assertEqual(caesar.describe_reading("A-Z", ALPHABET, 25, 0), "A-Z, backward: A=26 B=25 C=24")
        self.assertEqual(caesar.describe_reading("A-Z without W", NO_W, 1, 22), "A-Z without W, forward: A=3 B=4 C=5")
        # 3*15 + 7 = 52 = 0 (A), 3*24 + 7 = 79 = 1 (B) mod 26
        self.assertEqual(caesar.describe_reading("A-Z", ALPHABET, 3, 7), "A-Z, letter = (3n + 7) mod 26: A=15 B=24 C=7")

    def test_lay_over_keeps_clear_text(self):
        tokens = caesar.number_tokens("5.7.20.5 : R. 1m16")
        self.assertEqual(caesar.lay_over_numbers(tokens, "EGTEAP"), "E.G.T.E : R. AmP")


@unittest.skipUnless(NATIVE, "native library not built")
class NumberRankingTests(unittest.TestCase):
    """Planted English encoded as numbers: the right reading must rank first."""

    @classmethod
    def setUpClass(cls):
        cls.model = ns.load_ngram_scores(ns.DEFAULT_NGRAM_PATH)

    def best(self, text, affine=False):
        tokens = caesar.number_tokens(text)
        readings = caesar.rank_number_readings(tokens, self.model, affine=affine)
        return readings[0], readings

    def test_a1z26_ranked_first(self):
        best, readings = self.best(encode(PLAIN, lambda c: ALPHABET.index(c) + 1))
        self.assertEqual((best['name'], best['a'], best['b'], best['m']), ("A-Z", 1, 25, 26))
        self.assertEqual(best['letters'], PLAIN.replace(" ", ""))
        self.assertEqual(sum(1 + r['same'] for r in readings), 2 * 26 + 3 * 2 * 25)   # every Caesar reading

    def test_a3_without_w_ranked_first(self):
        self.assertNotIn("W", PLAIN_NO_W)
        best, _ = self.best(encode(PLAIN_NO_W, lambda c: NO_W.index(c) + 3))
        self.assertEqual((best['name'], best['a'], best['b'], best['m']), ("A-Z without W", 1, 22, 25))
        self.assertEqual(best['letters'], PLAIN_NO_W.replace(" ", ""))
        self.assertTrue(best['key'].endswith("A=3 B=4 C=5"))

    def test_backward_alphabet_ranked_first(self):
        best, _ = self.best(encode(PLAIN, lambda c: 26 - ALPHABET.index(c), separator="-"))   # Z=1 ... A=26
        self.assertEqual((best['name'], best['a'], best['b']), ("A-Z", 25, 0))
        self.assertEqual(best['letters'], PLAIN.replace(" ", ""))
        self.assertIn("backward", best['key'])

    def test_affine_a3_ranked_first(self):
        # the reading letter = (3n + 7) mod 26, i.e. n = 9 * (letter - 7) mod 26 (9 = 3^-1 mod 26)
        text = encode(PLAIN, lambda c: (9 * (ALPHABET.index(c) - 7)) % 26)
        best, readings = self.best(text, affine=True)
        self.assertEqual((best['name'], best['a'], best['b']), ("A-Z", 3, 7))
        self.assertEqual(best['letters'], PLAIN.replace(" ", ""))
        self.assertEqual(sum(1 + r['same'] for r in readings), 12 * 26 + 3 * 20 * 25)   # every affine reading
        # the Caesar readings do not include a = 3
        self.assertNotEqual(self.best(text)[0]['letters'], PLAIN.replace(" ", ""))

    def test_digit_pairs(self):
        best, _ = self.best("".join(f"{ALPHABET.index(c) + 1:02d}" for c in "THEOLDMANANDTHESEA"))
        self.assertEqual(best['letters'], "THEOLDMANANDTHESEA")

    def test_clear_words_are_shown_and_not_scored(self):
        words = PLAIN.split()[:24]
        clear = {i for i in range(len(words)) if i % 3 == 2}
        text = " ".join(word.lower() if i in clear else "-".join(str(ALPHABET.index(c) + 1) for c in word)
                        for i, word in enumerate(words))
        tokens = caesar.number_tokens(text)
        self.assertEqual(tokens.digit_mode, "numbers")
        best = caesar.rank_number_readings(tokens, self.model)[0]
        self.assertEqual((best['name'], best['a'], best['b']), ("A-Z", 1, 25))
        numbered = "".join(word for i, word in enumerate(words) if i not in clear)
        self.assertEqual(best['letters'], numbered)
        self.assertEqual(best['score'], ns.score_text(numbered, self.model))      # clear words not scored
        expected = " ".join(word.lower() if i in clear else "-".join(word) for i, word in enumerate(words))
        self.assertEqual(caesar.lay_over_numbers(tokens, best['letters']), expected)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            caesar.solve_numbers(text, model=self.model)
        self.assertIn(expected, printed.getvalue())

    def test_same_letters_are_listed_once(self):
        # numbers 1-9 only: A-Z and the 25-letter alphabets agree on A-I
        best, readings = self.best(encode("HIDE A BIG HEAD BEHIND A BIG HEDGE", lambda c: ALPHABET.index(c) + 1))
        self.assertEqual(len({r['letters'] for r in readings}), len(readings))
        self.assertEqual((best['name'], best['letters']), ("A-Z", "HIDEABIGHEADBEHINDABIGHEDGE"))
        self.assertGreaterEqual(best['same'], 2)

    def test_custom_alphabet_is_ranked_too(self):
        keyed = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
        text = encode(PLAIN, lambda c: keyed.index(c) + 1)
        with contextlib.redirect_stdout(io.StringIO()):
            _, readings = caesar.solve_numbers(text, alphabet=keyed, model=self.model)
        self.assertEqual((readings[0]['name'], readings[0]['letters']), (f"custom {keyed}", PLAIN.replace(" ", "")))

    def test_caesar_run_mode_3(self):
        text = encode(PLAIN, lambda c: ALPHABET.index(c) + 1)
        with english_session():
            printed = run_scripted(caesar, ["1", text, "", "3"])
        self.assertIn("[3]", printed)
        self.assertIn("The input reads as numbers", printed)
        self.assertIn("   " + encode(PLAIN, lambda c: c), printed)      # best reading, laid over the text

    def test_affine_run_numbers_by_default(self):
        text = encode(PLAIN, lambda c: (9 * (ALPHABET.index(c) - 7)) % 26)
        with english_session():
            printed = run_scripted(affine, [text, "", "", "N"])          # Enter = read the numbers
        self.assertIn("letter = (3n + 7) mod 26", printed)
        self.assertIn("   " + encode(PLAIN, lambda c: c), printed)


@unittest.skipUnless(NATIVE, "native library not built")
class LetterModeTests(unittest.TestCase):
    """The letter Caesar and Affine give exactly what they gave before."""

    @classmethod
    def setUpClass(cls):
        cls.model = ns.load_ngram_scores(ns.DEFAULT_NGRAM_PATH)

    def test_caesar_decipher_unchanged(self):
        texts = ["WKH TXLFN EURZQ IRA", "Mixed case, 123 + signs; Été ΑΣ İ ß!", ""]
        for alphabet in (ALPHABET, NO_W, ALPHABET + "0123456789", "AABBC", "abcdefghijklmnopqrstuvwxyz", ""):
            for text in texts:
                for shift in (-27, -1, 0, 3, 25, 26, 99):
                    self.assertEqual(caesar.caesar_decipher(text, shift, alphabet),
                                     reference_caesar_decipher(text, shift, alphabet))

    def test_caesar_brute_force_unchanged(self):
        cipher = reference_caesar_decipher(PLAIN, -3, ALPHABET).upper()          # Caesar shift 3
        for text, alphabet in ((cipher, ALPHABET), (cipher + " 42, ok?", ALPHABET + "0123456789"), (cipher, NO_W)):
            with contextlib.redirect_stdout(io.StringIO()):
                results = caesar.brute_force_caesar(text, alphabet, self.model)
            self.assertEqual(results, reference_brute_force_caesar(text, alphabet, self.model))
        with contextlib.redirect_stdout(io.StringIO()):
            best = caesar.brute_force_caesar(cipher, ALPHABET, self.model)[0]
        self.assertEqual((best['shift'], best['text']), (3, PLAIN.lower()))

    def test_affine_unchanged(self):
        def encrypt(text, a, b):
            return "".join(ALPHABET[(a * ALPHABET.index(c) + b) % 26] if c in ALPHABET else c for c in text)
        mixed = encrypt(PLAIN, 5, 8)[:60].capitalize() + ", 1893 + tail!"
        for alphabet in (ALPHABET, ALPHABET + "0123456789", "AABBCDE"):
            with contextlib.redirect_stdout(io.StringIO()):
                results = affine.brute_force_affine(mixed, alphabet, self.model)
            self.assertEqual(results, reference_brute_force_affine(mixed, alphabet, self.model))
        with contextlib.redirect_stdout(io.StringIO()):
            best = affine.brute_force_affine(encrypt(PLAIN, 5, 8), ALPHABET, self.model)[0]
        self.assertEqual((best['a'], best['b'], best['plaintext']), (5, 8, PLAIN))

    def test_letter_text_menu_has_no_numbers_mode(self):
        cipher = reference_caesar_decipher(PLAIN, -3, ALPHABET).upper()
        with english_session():
            printed = run_scripted(caesar, ["1", cipher, "", "2"])
        self.assertNotIn("[3] Numbers as letter positions", printed)
        self.assertIn("Enter your choice (1 or 2): ", printed)
        self.assertIn(f"| {PLAIN.lower()[:50]}...", printed)
        with english_session():
            printed = run_scripted(affine, [cipher, "", "N"])
        self.assertNotIn("letter positions", printed)
        self.assertIn("Rank #1: Key: ", printed)


@unittest.skipUnless(NATIVE, "native library not built")
class LanguageTests(unittest.TestCase):
    def test_scores_use_the_session_language(self):
        french = ns.available_language_models().get("french")
        if french is None:
            self.skipTest("no French model")
        cipher = reference_caesar_decipher(PLAIN, -3, ALPHABET).upper()
        saved = os.environ.get(ns.LANGUAGE_ENV)
        try:
            ns.set_language("french")
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                results = caesar.brute_force_caesar(cipher, ALPHABET)
                _, readings = caesar.solve_numbers(encode(PLAIN, lambda c: ALPHABET.index(c) + 1))
        finally:
            if saved is None:
                os.environ.pop(ns.LANGUAGE_ENV, None)
            else:
                os.environ[ns.LANGUAGE_ENV] = saved
        model = ns.load_ngram_scores(french)
        for result in results:
            self.assertEqual(result['bigram_score'], ns.score_text(result['text'], model))
        for reading in readings:
            self.assertEqual(reading['score'], ns.score_text(reading['letters'], model))
        self.assertIn("(French)", printed.getvalue())
        self.assertIn(french.name, printed.getvalue())


if __name__ == "__main__":
    unittest.main()
