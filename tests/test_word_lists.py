"""Tests for the per-language word lists (Dictionaries/) and how the tools find them.
Run: python -m unittest tests.test_word_lists"""
import contextlib
import io
import os
import sys
import unittest
import unittest.mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import native  # noqa: E402
import ngram_scoring as ns  # noqa: E402


def session(language):
    return unittest.mock.patch.dict(os.environ, {ns.LANGUAGE_ENV: language})


class WordListTests(unittest.TestCase):
    def test_every_language_has_a_list_of_a_to_z_words(self):
        for language in ns.languages():
            path = ns.word_list_path(None, language)
            self.assertEqual(path.name, f"{language}.txt", language)
            with open(path, encoding="utf-8") as handle:
                words = [word for word in map(str.strip, handle) if word]
            self.assertGreater(len(words), 20_000, language)
            if language != "english":      # the English list keeps a few entries with hyphens or digits
                letters = "".join(words)   # no word is empty: all of them are a-z exactly when the joined text is
                self.assertTrue(letters.isascii() and letters.isalpha() and letters.islower(), language)

    def test_resolution(self):
        with session("english"):
            self.assertEqual(ns.word_list_path(), ns.ENGLISH_WORDS)
        with session("french"):
            self.assertEqual(ns.word_list_path().name, "french.txt")
            self.assertEqual(ns.word_list_path("my_words.txt").name, "my_words.txt")   # a user's own list wins
        self.assertEqual(ns.word_list_path(None, "klingon"), ns.ENGLISH_WORDS)       # no list: English

    @unittest.skipUnless(native.available(), "native library not built")
    def test_french_dictionary_attack_finds_a_french_key(self):
        import vigenere
        plain = ("LEPETITVILLAGESETROUVAITAUBORDDELARIVIEREENTOURRDECHAMPSDEBLEETDEVIGNESCHAQUEMATIN"
                 "LESPAYSANSPARTAIENTTRAVAILLERAVANTLELEVERDUSOLEIL")
        key = "LANTERNE"
        cipher = "".join(chr((ord(p) + ord(key[i % 8]) - 130) % 26 + 65) for i, p in enumerate(plain))
        with session("french"), contextlib.redirect_stdout(io.StringIO()):
            model = ns.load_ngram_scores(ns.default_ngram_path())
            results = vigenere.run_dictionary_attack(cipher, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", model,
                                                     {"min_ioc": 0.0, "max_ioc": 1.0})
        self.assertEqual(results[0]["key"], "LANTERNE")

    @unittest.skipUnless(native.available(), "native library not built")
    def test_word_pattern_dictionary_per_language(self):
        import pattern_isomorphism as pi
        english = pi.load_dictionary("english")
        self.assertEqual({w for w in english.words if len(w) == 1}, {"A", "I"})
        french = pi.load_dictionary("french")
        self.assertIn("LANTERNE", french.words)
        self.assertIn("A", french.words)          # French one-letter word, from the top of the list
        self.assertIsNot(english, french)
        with session("french"):
            self.assertIs(pi.load_dictionary(), french)


if __name__ == "__main__":
    unittest.main()
