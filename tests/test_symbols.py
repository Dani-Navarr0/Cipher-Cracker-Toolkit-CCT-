"""Tests for symbols.py (ciphertexts written with any symbols) and the shared
n-gram model picker in ngram_scoring. Run: python -m unittest tests.test_symbols"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import ngram_scoring as ns  # noqa: E402
import symbols as sy  # noqa: E402


class TokenizeTests(unittest.TestCase):
    def test_letter_text_reads_as_before(self):
        """A-Z text gives one symbol per letter, exactly the letters text_to_codes keeps."""
        text = "Attack at dawn, then RETREAT!"
        t = sy.tokenize(text)
        self.assertTrue(t.is_letters())
        self.assertEqual("".join(t.symbols), ns.codes_to_text(ns.text_to_codes(text)))
        self.assertEqual(t.letter_codes(), ns.text_to_codes(text))

    def test_digits_and_letters_one_per_character(self):
        t = sy.tokenize("N — 1rc 175t6e 4 p 87f5c")
        self.assertEqual(t.digit_mode, "chars")
        self.assertEqual("".join(t.symbols), "N1RC175T6E4P87F5C")
        self.assertEqual(len(t.words()), 6)
        self.assertEqual(t.lay_over("x" * len(t)), "x — xxx xxxxxx x x xxxxx")

    def test_numbers_as_letter_positions(self):
        t = sy.tokenize("4. 7. 4. 7. 24. 11. 7. 16. 21.")
        self.assertEqual(t.digit_mode, "numbers")
        self.assertEqual(t.symbols, ("4", "7", "4", "7", "24", "11", "7", "16", "21"))
        self.assertEqual(t.codes[:4], bytes([0, 1, 0, 1]))
        # numbers between clear letters (a Caesar shift written in numbers)
        self.assertEqual(sy.tokenize("5.7.20.5 : R. 1m16 : 25.1.7.8e23l16.5").digit_mode, "numbers")

    def test_auto_digit_modes(self):
        self.assertEqual(sy.detect_digit_mode("LETTERS ONLY"), "chars")
        self.assertEqual(sy.detect_digit_mode("0512151619"), "pairs")
        self.assertEqual(sy.detect_digit_mode("12345 67890 13579 24680"), "chars")      # transmission groups
        self.assertEqual(sy.detect_digit_mode("4513 38101 34202 69536"), "numbers")     # code numbers
        self.assertEqual(sy.tokenize("0512 1516", digits="pairs").symbols, ("05", "12", "15", "16"))
        # zero-padded A=01 pairs written word by word (HELLO WORLD)
        self.assertEqual(sy.detect_digit_mode("0805121215 2315181204"), "pairs")
        self.assertEqual(sy.detect_digit_mode("0990837 0430827 3050190809"), "chars")   # long odd runs
        self.assertEqual(sy.detect_digit_mode("0990837"), "chars")                      # one long odd run

    def test_non_decimal_digits_do_not_crash(self):
        """Characters that pass str.isdigit() but are not decimal digits ('²',
        '➀') are folded or kept as signs, never parsed as numbers."""
        for digits in sy.DIGIT_MODES:
            sy.tokenize("4² 7 ➀➁ 13", digits=digits)
        self.assertIn("➀", sy.tokenize("➀➁ 13 5", digits="numbers").alphabet)

    def test_signs_are_symbols_punctuation_is_not(self):
        t = sy.tokenize("+x5pmh +xl5t4r. qxl, hxdl!")
        self.assertIn("+", t.alphabet)
        self.assertNotIn(".", t.alphabet)
        self.assertEqual(sy.tokenize("a+b", ignore="+").symbols, ("A", "B"))

    def test_case_and_accents(self):
        self.assertEqual(sy.tokenize("Été").symbols, ("E", "T", "E"))
        self.assertEqual(sy.tokenize("Été", keep_accents=True).symbols, ("É", "T", "É"))
        t = sy.tokenize("Nn", case_sensitive=True)
        self.assertEqual(t.size, 2)
        self.assertEqual(sy.tokenize("Nn").size, 1)

    def test_tokenize_many_shares_one_alphabet(self):
        a, b = sy.tokenize_many(["7a1", "a7 9"])
        self.assertEqual(a.alphabet, b.alphabet)
        self.assertEqual(a.codes[1], b.codes[0])          # 'A' has one code in both texts
        self.assertEqual(b.size, 4)

    def test_limits_and_helpers(self):
        with self.assertRaises(ValueError):
            sy.tokenize(" ".join(str(n) for n in range(300)), digits="numbers")
        with self.assertRaises(ValueError):
            sy.tokenize("abc", digits="words")
        t = sy.tokenize("abca")
        self.assertEqual(t.relabelled(), "ABCA")
        self.assertEqual(sy.symbol_counts(t)[0], ("A", 2))
        self.assertAlmostEqual(sy.index_of_coincidence(t.codes), 2 / 12)
        with self.assertRaises(ValueError):
            t.lay_over("xy")


class ModelChoiceTests(unittest.TestCase):
    def test_english_sizes_keep_their_numbers_and_languages_follow(self):
        choices = ns.ngram_model_choices()
        numbers = [number for number, _, _ in choices]
        self.assertEqual(numbers[:5], [2, 3, 4, 5, 6])
        self.assertEqual(numbers, list(range(2, 2 + len(choices))))
        by_label = {label: path for _, label, path in choices}
        self.assertEqual(by_label["English 5-grams"], ns.DEFAULT_NGRAM_PATH)
        self.assertIn("French 5-grams", by_label)
        self.assertTrue(all(path.is_file() for _, _, path in choices))

    def test_language_models_load(self):
        french = ns.available_language_models()["french"]
        model = ns.load_ngram_scores(french)
        self.assertEqual((model.size, len(model.scores)), (5, 26 ** 5))


if __name__ == "__main__":
    unittest.main()
