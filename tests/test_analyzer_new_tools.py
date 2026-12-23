"""The Unknown Cipher Analyzer on the ciphers of tools 27 and 55-57.
Run: python -m unittest tests.test_analyzer_new_tools"""
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import checkerboard  # noqa: E402
import cipher_profile as cp  # noqa: E402
import morse_ciphers as mc  # noqa: E402
import native  # noqa: E402
import nihilist  # noqa: E402
import two_square  # noqa: E402
from ngram_scoring import codes_to_text  # noqa: E402
from test_cipher_profile import PLAINTEXT  # noqa: E402

PLAIN = codes_to_text(PLAINTEXT)
SQUARE = "ZEBRASCDFGHIKLMNOPQTUVWXY"


def tools(profile):
    return [module for pathway in profile.pathways for module, _ in pathway.tools]


@unittest.skipUnless(native.available(), "native library not built")
class NewToolPathwayTests(unittest.TestCase):
    def test_nihilist(self):
        """Separated or in a row, with 100-110 as 00-10 or three digits: the key length is found."""
        for three_digits in (False, True):
            cipher = nihilist.encrypt(PLAIN[:120], SQUARE, nihilist.read_key("RUSSIAN", SQUARE), three_digits)
            for text in (cipher, cipher.replace(" ", ""), cipher.replace(" ", ",")):
                with self.subTest(text=text[:20]):
                    first = cp.profile(text).pathways[0]
                    self.assertEqual((first.title, first.strength), ("Nihilist substitution, key length 7", "strong"))
                    self.assertEqual(first.tools[0][0], "nihilist")

    def test_sums_without_a_repeating_key_are_not_nihilist(self):
        rng = random.Random(1)
        sums = [rng.choice(sorted(nihilist.SUMS)) for _ in range(60)]
        self.assertEqual(cp.nihilist_periods(" ".join(map(str, sums))), (sums, []))
        self.assertEqual(cp.nihilist_periods("not numbers"), ([], []))
        self.assertNotIn("nihilist", tools(cp.profile(" ".join(map(str, sums)))))

    def test_checkerboard(self):
        digits = checkerboard.encrypt(PLAIN[:150], checkerboard.straddling_board(checkerboard.STRADDLING_EXAMPLE))
        grouped = " ".join(digits[i:i + 5] for i in range(0, len(digits), 5))
        self.assertIn("checkerboard", tools(cp.profile(digits)))
        self.assertEqual(cp.profile(grouped).pathways[0].tools[0][0], "checkerboard")

    def test_morbit_and_pollux_are_solved_at_once(self):
        rng = random.Random(2)
        for kind in ("morbit", "pollux"):
            cipher = mc.encrypt(kind, PLAIN[:80], mc.read_key(kind, mc.KINDS[kind].example), rng)
            for text in (cipher, " ".join(cipher[i:i + 5] for i in range(0, len(cipher), 5))):
                with self.subTest(kind=kind, text=text[:12]):
                    profile = cp.profile(text)
                    best = cp.run_instant_attacks(profile)[0]
                    self.assertEqual((best.method, best.plaintext), (mc.KINDS[kind].name, PLAIN[:80]))
                    self.assertTrue(cp.judge(best.fitness, best.refs).startswith("reads"))
                    self.assertIn("morse_ciphers", tools(profile))

    def test_two_square(self):
        """Doubled pairs rule out Playfair, not the two-square ciphers."""
        cipher = two_square.encrypt(PLAIN[:300], SQUARE, "KEYWORDABCFGHILMNPQSTUVXZ")
        profile = cp.profile(cipher)
        self.assertGreater(profile.stats["aligned_doubles"], 0)
        self.assertIn("two_square", tools(profile))
        self.assertIn("Playfair applied directly", [what for what, _ in profile.ruled_out])

    def test_only_digits_in_a_row_or_in_equal_groups_are_a_digit_text(self):
        for text, expected in (("8" * 9 + "7" * 9 + "6145239", "8" * 9 + "7" * 9 + "6145239"),
                               ("12345 67890 12345 67890 123", "12345678901234567890123"),
                               ("12 34 56 78 90 12 34 56 78 90 11", None),
                               ("5 12 8 20 1 19 7 3 9 26 14 2 8 1 6 4 11 21 23 25 18", None),
                               ("12345,67890,12345,67890", None), (PLAIN[:60], None)):
            with self.subTest(text=text):
                self.assertEqual(cp.digit_text(cp.prepare(text)), expected)


if __name__ == "__main__":
    unittest.main()
