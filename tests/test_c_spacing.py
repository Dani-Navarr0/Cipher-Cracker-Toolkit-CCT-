"""Tests for the word-spacing engine (native/spacing.c, ngram_scoring.add_spaces)
against the Python version it replaced (kept here as the test-only reference;
the output must be identical, ties included) and against every spacing of
short texts.
Run: python -m unittest tests.test_c_spacing"""
import ctypes
import os
import random
import sys
import unittest
import unittest.mock
from itertools import product
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import native  # noqa: E402
import ngram_scoring as ng  # noqa: E402
from native import spacing  # noqa: E402

LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# ---- test-only references

def ref_add_spaces(text, model):
    """The Python add_spaces that native/spacing.c replaced, unchanged."""
    alphabet_indices = {char: index for index, char in enumerate(model.alphabet)}
    letters = "".join(
        char for char in text.upper()
        if char in alphabet_indices and char != " "
    )
    if not letters:
        return ""

    scores = model.scores
    ngram_size = model.size
    alphabet_size = len(model.alphabet)
    space = alphabet_indices[" "]
    suffix_modulus = alphabet_size ** (ngram_size - 1)

    # The text is modelled as " " + letters (with optional spaces) + " ".
    # A suffix is the last (ngram_size - 1) symbols packed into an integer.
    # Its length is implied by the symbol count, which is fixed for every
    # state at a given position: 1 + letters consumed + spaces inserted.
    def append_symbol(suffix, symbol_count, symbol, score):
        ngram_index = suffix * alphabet_size + symbol
        if symbol_count + 1 >= ngram_size:
            score += scores[ngram_index]
        return ngram_index % suffix_modulus, score

    # Keep separate paths by suffix and number of inserted spaces so each
    # state has the same eventual n-gram count and can be safely merged
    # (the final objective is a mean, so it does not decompose otherwise).
    initial_suffix, initial_score = append_symbol(0, 0, space, 0)
    paths = {(initial_suffix, 0): initial_score}
    # history[position][state] = (previous state, whether a space precedes the letter)
    history = []
    for position, letter in enumerate(letters):
        letter_code = alphabet_indices[letter]
        next_paths = {}
        back_pointers = {}
        choices = (False, True) if position else (False,)
        for state, score in paths.items():
            suffix, space_count = state
            for insert_space in choices:
                symbol_count = 1 + position + space_count
                next_suffix, next_score = suffix, score
                next_space_count = space_count
                if insert_space:
                    next_suffix, next_score = append_symbol(next_suffix, symbol_count, space, next_score)
                    symbol_count += 1
                    next_space_count += 1
                next_suffix, next_score = append_symbol(next_suffix, symbol_count, letter_code, next_score)
                next_state = (next_suffix, next_space_count)
                current = next_paths.get(next_state)
                if current is None or next_score > current:
                    next_paths[next_state] = next_score
                    back_pointers[next_state] = (state, insert_space)
        paths = next_paths
        history.append(back_pointers)

    letter_count = len(letters)

    def path_quality(item):
        (suffix, space_count), score = item
        symbol_count = 1 + letter_count + space_count
        _, score_with_end_boundary = append_symbol(suffix, symbol_count, space, score)
        ngram_count = letter_count + space_count + 3 - ngram_size
        mean_score = score_with_end_boundary / ngram_count if ngram_count > 0 else 0.0
        return mean_score, -space_count

    state = max(paths.items(), key=path_quality)[0]
    output = []
    for position in range(letter_count - 1, -1, -1):
        state, insert_space = history[position][state]
        output.append(letters[position])
        if insert_space:
            output.append(" ")
    return "".join(reversed(output))


def ref_mean(spaced, model):
    """Mean n-gram score of " " + spaced + " " (0 without a complete n-gram)."""
    symbols = [model.alphabet.index(char) for char in f" {spaced} "]
    totals = []
    for start in range(len(symbols) - model.size + 1):
        index = 0
        for symbol in symbols[start:start + model.size]:
            index = index * len(model.alphabet) + symbol
        totals.append(model.scores[index])
    return sum(totals) / len(totals) if totals else 0.0


def synthetic_model(rng, size, alphabet, values):
    """A model with random scores out of ``values``: few values make many ties."""
    return SimpleNamespace(size=size, alphabet=alphabet,
                           scores=bytes(rng.choices(values, k=len(alphabet) ** size)))


def with_space_at(letters, place):
    return letters[:place] + " " + letters[place:]


def language_model(language):
    path = next(p for p in ng.available_spacing_models() if p.parent.name.lower() == language)
    return ng.load_spacing_model(path)


def corpus_letters(language):
    text = ng.language_corpus_path(language).read_text(encoding="latin-1")
    return "".join(char for char in text if char in LETTERS)


class LanguageModelTests(unittest.TestCase):
    """The 5-gram models of N-grams/Spaces: identical to the reference."""

    def compare(self, language, seed):
        rng, model, corpus = random.Random(seed), language_model(language), corpus_letters(language)
        lengths = list(range(0, 13)) + [rng.randint(13, 120) for _ in range(12)] + [120]
        for n in lengths:
            start = rng.randrange(len(corpus) - n)
            for text in (corpus[start:start + n], "".join(rng.choices(LETTERS, k=n))):
                with self.subTest(language=language, text=text):
                    self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model))

    def test_english(self):
        self.compare("english", 1)

    def test_french(self):
        self.compare("french", 2)

    def test_german(self):
        self.compare("german", 3)

    def test_finnish(self):
        self.compare("finnish", 4)

    def test_long_texts(self):
        rng = random.Random(5)
        for language, n in (("english", 400), ("spanish", 350), ("polish", 300)):
            model, corpus = language_model(language), corpus_letters(language)
            start = rng.randrange(len(corpus) - n)
            text = corpus[start:start + n]
            self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model), language)
        text = "".join(rng.choices(LETTERS, k=300))
        model = language_model("english")
        self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model))

    def test_reads_as_words(self):
        self.assertEqual(ng.add_spaces("THEYWEREWALKINGTOTHESTATIONWHENITSTARTEDTORAIN", language_model("english")),
                         "THEY WERE WALKING TO THE STATION WHEN IT STARTED TO RAIN")

    def test_2000_letters_keep_every_letter(self):
        text = corpus_letters("english")[:2000]
        spaced = ng.add_spaces(text, language_model("english"))
        self.assertEqual(spaced.replace(" ", ""), text)
        self.assertNotIn("  ", spaced)
        self.assertEqual(spaced, spaced.strip())


class SyntheticModelTests(unittest.TestCase):
    """Small models with few distinct scores, where most spacings tie."""
    VALUES = ((0,), (7,), (0, 1), (0, 0, 0, 1), (0, 1, 2), (3, 5, 8), (0, 255), range(256))

    def compare(self, seed, size, letters, models, texts, longest):
        rng = random.Random(seed)
        for trial in range(models):
            alphabet = with_space_at(letters, rng.randint(0, len(letters)))
            model = synthetic_model(rng, size, alphabet, self.VALUES[trial % len(self.VALUES)])
            for _ in range(texts):
                text = "".join(rng.choices(letters, k=rng.randint(1, longest)))
                self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model),
                                 (size, alphabet, self.VALUES[trial % len(self.VALUES)], text))

    def test_sizes_1_to_6_with_ties(self):
        for size in range(1, 7):
            self.compare(size, size, "ABC", 32, 8, 40)

    def test_larger_sizes(self):
        for size in (7, 8, 9):
            self.compare(size, size, "AB", 16, 6, 30)

    def test_one_letter_alphabet(self):
        for size in range(1, 7):
            self.compare(10 + size, size, "A", 16, 4, 30)

    def test_26_letters_with_ties(self):
        for size in (2, 3, 4):
            self.compare(20 + size, size, LETTERS, 8, 4, 60)

    def test_longer_texts_with_ties(self):
        for size in range(2, 7):
            self.compare(30 + size, size, "ABCD", 4, 1, 150)

    def test_means_are_compared_in_double_precision(self):
        """Texts whose two best spacings have means that are equal as 32-bit floats."""
        for seed in (59, 231):
            rng = random.Random(seed)
            model = SimpleNamespace(size=3, alphabet="ABCD ", scores=bytes(rng.choices((254, 255), k=5 ** 3)))
            text = "".join(rng.choices("ABCD", k=400))
            self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model), seed)

    def test_best_of_every_spacing(self):
        """Short texts: no spacing has a higher mean, nor the same mean with fewer spaces."""
        rng = random.Random(40)
        for trial in range(60):
            size = 1 + trial % 6
            model = synthetic_model(rng, size, with_space_at("ABC", trial % 4), self.VALUES[trial % 8])
            text = "".join(rng.choices("ABC", k=1 + trial % 8))
            best = max((ref_mean(spaced, model), -spaced.count(" "))
                       for flags in product(("", " "), repeat=len(text) - 1)
                       for spaced in ["".join(a + b for a, b in zip(("",) + flags, text))])
            found = ng.add_spaces(text, model)
            self.assertEqual(found.replace(" ", ""), text)
            self.assertEqual((ref_mean(found, model), -found.count(" ")), best, (size, model.alphabet, text))


class EdgeCaseTests(unittest.TestCase):
    def test_no_letters(self):
        model = language_model("english")
        for text in ("", " ", "123 ,.-\n"):
            self.assertEqual(ng.add_spaces(text, model), "")

    def test_shorter_than_the_ngrams(self):
        rng = random.Random(50)
        for size in range(1, 7):
            for place in range(3):
                for values in ((0,), (0, 1), range(256)):
                    model = synthetic_model(rng, size, with_space_at("AB", place), values)
                    for n in range(1, size + 2):
                        for text in map("".join, product("AB", repeat=n)):
                            self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model), (size, place))

    def test_other_characters_are_dropped_and_case_folded(self):
        model = language_model("english")
        text = "It was, in 1912, a dark\nand stormy night; caf\u00e9 stra\u00dfe"
        self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model))
        self.assertEqual(ng.add_spaces(text, model), ng.add_spaces("ITWASINADARKANDSTORMYNIGHTCAFSTRASSE", model))

    def test_alphabet_beyond_256_symbols(self):
        """Letter codes are 32-bit, so a large alphabet is not cut to a byte."""
        letters = "".join(chr(code) for code in range(0x4E00, 0x4E00 + 300))
        rng = random.Random(51)
        model = synthetic_model(rng, 2, with_space_at(letters, 280), range(256))
        text = "".join(rng.choices(letters, k=60))
        self.assertEqual(ng.add_spaces(text, model), ref_add_spaces(text, model))

    def test_table_of_the_wrong_size_is_refused(self):
        model = SimpleNamespace(size=3, alphabet="AB ", scores=bytes(26))
        with self.assertRaises(ValueError):
            ng.add_spaces("ABBA", model)

    def test_out_of_memory(self):
        """The engine returns -1 before it reads the text; the wrapper raises MemoryError."""
        i32, table = ctypes.c_int32, bytes(3 ** 5)
        ng.add_spaces("AB", SimpleNamespace(size=5, alphabet="AB ", scores=table))
        search = native._functions["cct_add_spaces"]        # declared by the call above
        for letters in (50_000_000, 2_000_000_000):        # 6 PB and more of back-pointers
            self.assertEqual(search((i32 * 1)(), letters, table, 5, 3, 2, ctypes.create_string_buffer(1)), -1)
        with unittest.mock.patch.object(native, "function", return_value=lambda *arguments: -1):
            with self.assertRaises(MemoryError):
                spacing.breaks([0, 1], table, 5, 3, 2)

    def test_missing_library(self):
        with unittest.mock.patch.object(native, "library", return_value=None), \
                unittest.mock.patch.dict(native._functions, clear=True):
            with self.assertRaises(native.NativeUnavailable):
                ng.add_spaces("ABBA", language_model("english"))
            self.assertEqual(ng.add_spaces("...", language_model("english")), "")


if __name__ == "__main__":
    unittest.main()
