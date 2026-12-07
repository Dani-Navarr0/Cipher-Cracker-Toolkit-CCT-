"""Tool 14 (pattern_isomorphism, Word Pattern Attack) on ciphertexts written
with digits, signs or numbers, and its unchanged behaviour on plain A-Z text.
Run: python -m unittest tests.test_pattern_symbols"""
import contextlib
import io
import os
import random
import re
import sys
import unittest
import unittest.mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import ngram_scoring as ns  # noqa: E402
import pattern_isomorphism as pi  # noqa: E402
import symbols as sy  # noqa: E402

PLAIN = "WE WILL ATTACK THE NORTHERN BRIDGE TOMORROW AT DAWN THE SOLDIERS BELIEVE THE COLONEL HAS A PLAN"
PUNCTUATED = "We will attack the northern bridge tomorrow at dawn. The soldiers believe the colonel has a plan!"
_ANSI = re.compile(r"\033\[[0-9;]*m")


def old_words(text):
    """test-only reference: how tool 14 split a ciphertext into words before
    symbols were supported (pattern_isomorphism.run at commit 2d3ddef)."""
    return [w for w in (re.sub(r"[^A-Z]", "", part) for part in text.upper().split()) if w]


def encipher(plain, cipher_symbols):
    """Simple substitution that keeps spaces and punctuation: plaintext letter
    i (A = 0) becomes cipher_symbols[i]."""
    return "".join(cipher_symbols[ord(c) - 65] if "A" <= c <= "Z" else c for c in plain.upper())


def run_tool(answers, **patches):
    """pattern_isomorphism.run() with the given answers to its prompts; the
    annealer runs are left out (anneal_candidates returns nothing) unless a
    patch says otherwise. Returns the printed text without colour codes."""
    patches.setdefault("anneal_candidates", unittest.mock.Mock(return_value=[]))
    out = io.StringIO()
    with contextlib.ExitStack() as stack:
        stack.enter_context(unittest.mock.patch("builtins.input", side_effect=list(answers)))
        for name, value in patches.items():
            stack.enter_context(unittest.mock.patch.object(pi, name, value))
        stack.enter_context(contextlib.redirect_stdout(out))
        pi.run()
    return _ANSI.sub("", out.getvalue())


class EnglishSession(unittest.TestCase):
    """These tests expect English scoring: fix the session language, whatever the shell sets."""
    def setUp(self):
        patcher = unittest.mock.patch.dict(os.environ, {ns.LANGUAGE_ENV: "english"})
        patcher.start()
        self.addCleanup(patcher.stop)


class PlainLetterTests(EnglishSession):
    """A ciphertext of plain letters is read and solved exactly as before."""

    def test_words_as_before(self):
        texts = ("Hello, World! DON'T stop: well-known U.S.A. \t tabs\nnew line", "QRX'Z YLIS ... A",
                 "x—y z", "A B C", "ABC-DEF ghi", "a", "", "   ")
        for text in texts:
            tokens = pi.read_words(text)
            self.assertTrue(tokens.is_letters(), text)
            words, symbol_of = pi.cipher_words(tokens)
            self.assertEqual(words, old_words(text), text)
            self.assertTrue(all(letter == symbol for letter, symbol in symbol_of.items()), text)

    def test_solution_as_before(self):
        sigma = random.Random(len(PLAIN)).sample(sy.ALPHABET, 26)
        cipher = encipher(PLAIN, sigma)
        words, _ = pi.cipher_words(pi.read_words(cipher))
        self.assertEqual(words, cipher.split())
        share, text, mapping = pi.best_solutions(words, use_annealing=False)[0]
        self.assertEqual((share, text), (1.0, PLAIN))
        self.assertEqual(mapping, {sigma[ord(p) - 65]: p for p in set(PLAIN) - {" "}})

    def test_run_asks_nothing_more_and_prints_the_letter_key(self):
        sigma = random.Random(len(PLAIN)).sample(sy.ALPHABET, 26)
        cipher = encipher(PLAIN, sigma).lower()
        printed = run_tool([cipher])                      # one answer: a second prompt would raise StopIteration
        plain_of = {sigma[ord(p) - 65]: p for p in set(PLAIN) - {" "}}
        key = "".join(plain_of.get(c, "?") for c in sy.ALPHABET)
        self.assertIn(f"1. 100% dictionary words  {PLAIN}\n", printed)
        self.assertIn(f"  Cipher {sy.ALPHABET}\n  Plain  {key}\n", printed)
        self.assertIn("(ranked by the share of letters in dictionary words; '?' = a letter nothing fixed)", printed)
        self.assertNotIn("Read as", printed)
        self.assertNotIn("Session language", printed)
        self.assertNotIn("31 Annealing", printed)        # the stale menu number is gone

    def test_too_few_words(self):
        printed = run_tool(["ABCDEFG"], best_solutions=unittest.mock.Mock())
        self.assertIn("Need a ciphertext with word spaces (at least two words).", printed)


class SymbolTests(EnglishSession):
    """Digits, signs and numbers are cipher symbols; whitespace separates words."""

    def test_numbers_written_apart(self):
        """Each number alone is not a word: wide gaps (' / ', two spaces, a line
        break) separate words, and with none the tool refuses instead of
        printing one-letter 'solutions'."""
        self.assertEqual(len(pi.read_words("8 5 12 12 15 / 23 15 18 12 4").words()), 2)
        self.assertEqual(len(pi.read_words("8 5 12 12 15  23 15 18 12 4").words()), 2)
        self.assertEqual(len(pi.read_words("WKH TXLFN EURZQ").words()), 3)
        printed = run_tool(["4. 7. 24. 11. 9. 3.", ""])
        self.assertIn("Every symbol stands alone", printed)
        self.assertNotIn("Solving", printed)

    def test_digits_and_letters_substitution_is_solved(self):
        cipher_symbols = list("0123456789abcdefghijklmnop")
        random.Random(1).shuffle(cipher_symbols)
        cipher = encipher(PUNCTUATED, cipher_symbols)
        tokens = pi.read_words(cipher)
        self.assertEqual(tokens.digit_mode, "chars")
        self.assertFalse(tokens.is_letters())
        self.assertTrue(any(s.isdigit() for s in tokens.alphabet))
        words, symbol_of = pi.cipher_words(tokens)
        self.assertEqual(len(words), len(PLAIN.split()))
        share, text, mapping = pi.best_solutions(words, use_annealing=False)[0]
        self.assertEqual((share, text), (1.0, PLAIN))
        key = pi.symbol_key(mapping, symbol_of)
        self.assertEqual(pi.lay_over(tokens, key), PUNCTUATED.upper())     # punctuation stays in place
        self.assertEqual(key, {cipher_symbols[ord(p) - 65].upper(): p for p in set(PLAIN) - {" "}})

    def test_numbers_as_symbols(self):
        numbers = list(range(1, 27))
        random.Random(2).shuffle(numbers)
        cipher = " ".join(".".join(str(numbers[ord(c) - 65]) for c in word) for word in PLAIN.split())
        tokens = pi.read_words(cipher)
        self.assertEqual(tokens.digit_mode, "numbers")
        words, symbol_of = pi.cipher_words(tokens)
        self.assertEqual([len(w) for w in words], [len(w) for w in PLAIN.split()])   # periods do not split words
        share, text, mapping = pi.best_solutions(words, use_annealing=False)[0]
        self.assertEqual((share, text), (1.0, PLAIN))
        self.assertEqual(pi.lay_over(tokens, pi.symbol_key(mapping, symbol_of)),
                         " ".join(".".join(word) for word in PLAIN.split()))

    def test_word_breaks_are_whitespace(self):
        tokens = pi.read_words("5.7.20.5 : R. 1m16")
        self.assertEqual(tokens.digit_mode, "numbers")
        self.assertEqual([[tokens.alphabet[c] for c in w] for w in tokens.words()],
                         [["5", "7", "20", "5"], ["R"], ["1", "M", "16"]])
        tokens = pi.read_words("N — 1rc 175t6e 4 p 87f5c.")
        self.assertEqual(["".join(tokens.alphabet[c] for c in w) for w in tokens.words()],
                         ["N", "1RC", "175T6E", "4", "P", "87F5C"])

    def test_run_prints_symbol_key_and_layout(self):
        cipher_symbols = list("0123456789abcdefghijklmnop")
        random.Random(1).shuffle(cipher_symbols)
        cipher = encipher(PUNCTUATED, cipher_symbols)
        printed = run_tool([cipher, ""])                  # Enter keeps the reading
        self.assertIn("Read as 79 symbols in 17 words, 19 distinct:", printed)
        self.assertIn("Digits: one symbol per digit.", printed)
        self.assertIn(f"1. 100% dictionary words  {PUNCTUATED.upper()}\n", printed)
        tokens = pi.read_words(cipher)
        plain_of = {cipher_symbols[ord(p) - 65].upper(): p for p in set(PLAIN) - {" "}}
        self.assertIn(f"  Cipher {''.join(tokens.alphabet)}\n  Plain  {''.join(plain_of[s] for s in tokens.alphabet)}\n",
                      printed)
        self.assertIn("'?' = a symbol nothing fixed", printed)

    def test_more_than_26_symbols_point_to_tool_13(self):
        cipher = " ".join(".".join(str(3 * k + j) for j in (1, 2, 3)) for k in range(10))      # 1..30
        solver = unittest.mock.Mock()
        printed = run_tool([cipher, ""], best_solutions=solver)
        self.assertIn("30 distinct symbols", printed)
        self.assertIn("homophonic", printed)
        self.assertIn("13 Substitution Solver", printed)
        solver.assert_not_called()
        with self.assertRaises(ValueError):
            pi.cipher_words(pi.read_words(cipher))

    def test_letters_only_reading_is_the_old_one(self):
        sigma = random.Random(len(PLAIN)).sample(sy.ALPHABET, 26)
        cipher = encipher(PLAIN, sigma).replace(" ", " 1944+ ", 1)
        tokens = pi.read_words(cipher, letters_only=True)
        self.assertTrue(tokens.is_letters())
        self.assertEqual(pi.cipher_words(tokens)[0], old_words(cipher))
        self.assertIn("1944+", tokens.lay_over("x" * len(tokens)))                        # kept in the layout
        printed = run_tool([cipher, "a", ""])            # [A] letters A-Z only, then Enter
        self.assertIn(f"1. 100% dictionary words  {PLAIN}\n", printed)
        self.assertIn(f"  Cipher {sy.ALPHABET}\n", printed)

    def test_key_rows_align_numbers(self):
        rows = _ANSI.sub("", pi.format_key(("E", "1", "16"), {"E": "T", "16": "A"})).splitlines()
        self.assertEqual(rows, ["  Cipher  E  1 16", "  Plain   T  ?  A"])

    def test_annealer_runs_on_symbol_codes(self):
        cipher_symbols = list("0123456789abcdefghijklmnop")
        random.Random(1).shuffle(cipher_symbols)
        words, symbol_of = pi.cipher_words(pi.read_words(encipher(PUNCTUATED, cipher_symbols)))
        mappings = pi.anneal_candidates(words, runs=1, steps=50_000)
        self.assertEqual(len(mappings), 1)
        self.assertEqual(set(mappings[0]), set("".join(words)))
        self.assertTrue(set(mappings[0].values()) <= set(sy.ALPHABET))
        self.assertEqual(len(pi.symbol_key(mappings[0], symbol_of)), len(symbol_of))


class LanguageTests(unittest.TestCase):
    def setUp(self):
        previous = os.environ.get(ns.LANGUAGE_ENV)
        self.addCleanup(lambda: os.environ.__setitem__(ns.LANGUAGE_ENV, previous) if previous is not None
                        else os.environ.pop(ns.LANGUAGE_ENV, None))
        ns.set_language("french")

    def test_french_uses_its_own_word_list(self):
        sigma = random.Random(len(PLAIN)).sample(sy.ALPHABET, 26)
        printed = run_tool([encipher(PLAIN, sigma)])
        self.assertNotIn("has no word list", printed)
        self.assertIn("ranked by the share of letters in dictionary words", printed)
        self.assertIs(pi.load_dictionary(), pi.load_dictionary("french"))

    def test_language_without_a_list_falls_back_to_english_and_ranks_by_fitness(self):
        import cipher_profile as cp
        sigma = random.Random(len(PLAIN)).sample(sy.ALPHABET, 26)
        cipher = encipher(PLAIN, sigma)
        with unittest.mock.patch.object(pi, "has_word_list", return_value=False):
            printed = run_tool([cipher])
            self.assertIn("Session language: French. It has no word list", printed)
            self.assertIn("ranked by French n-gram fitness", printed)
            fitness = cp.fitness_function(str(ns.default_ngram_path()))
            values = [fitness(ns.text_to_codes(text)) for _, text, _ in pi.best_solutions(cipher.split(), False)]
        self.assertGreater(len(values), 1)
        self.assertEqual(values, sorted(values, reverse=True))


if __name__ == "__main__":
    unittest.main()
