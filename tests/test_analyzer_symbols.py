"""Tests for the Unknown Cipher Analyzer on ciphertexts written with digits,
signs or numbers, and in another session language.
Run: python -m unittest tests.test_analyzer_symbols -v"""
import contextlib
import io
import os
import random
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import annealing  # noqa: E402
import cipher_analyzer as ca  # noqa: E402
import cipher_profile as cp  # noqa: E402
import ngram_scoring as ng  # noqa: E402
import symbols as sy  # noqa: E402
from native import screens  # noqa: E402
from ngram_scoring import codes_to_text, text_to_codes  # noqa: E402
from test_cipher_profile import PLAINTEXT  # noqa: E402

# A simple substitution into 16 letters and the 10 digits (26 symbols).
_KEY = random.Random(7).sample("ABCDEFGHIJKLMNOP0123456789", 26)
MIXED = "".join(_KEY[c] for c in PLAINTEXT)
# The Le Figaro example that the letters-only reading refused (17 letters).
FIGARO = "N — 1rc 175t6e 4 p 87f5c 87 be68 b6ct 6cj 20 06rc."
# Alphabet positions shifted by 3 (A = 4 ... Z = 29), one number per letter.
NUMBERS = " ".join(str(c + 4) for c in PLAINTEXT)
# A Caesar ciphertext with a clear-text year standing apart.
CAESAR = codes_to_text(bytes((c + 3) % 26 for c in PLAINTEXT[:200]))
CAESAR_WITH_YEAR = f"{CAESAR[:100]} 1944 {CAESAR[100:]}"
# French written for this test (not taken from the reference corpus).
FRENCH = ("Le voyageur arriva au village au moment ou le soleil se couchait derriere les collines. Les habitants "
          "etaient reunis sur la place pour celebrer la fin des moissons, et personne ne remarqua sa presence. Il "
          "chercha une auberge pour la nuit, mais toutes les chambres etaient deja occupees par les marchands "
          "venus de la ville voisine pour la grande foire du lendemain.")


def homophonic():
    """PLAINTEXT under a homophonic key over 36 symbols (A-Z and 0-9)."""
    extra = {4: "012", 19: "34", 0: "5", 14: "6", 8: "7", 13: "8", 18: "9"}   # E, T, A, O, I, N, S
    rng = random.Random(3)
    return "".join(rng.choice(ng.codes_to_text(bytes([c])) + extra.get(c, "")) for c in PLAINTEXT)


@contextlib.contextmanager
def guarded_c_scoring():
    """Fail if codes of 26 or more reach the C n-gram scoring or the C periodicity."""
    fitness_call, periodicity = annealing.Fitness.__call__, screens.periodicity

    def checked_fitness(self, codes):
        assert max(codes, default=0) < 26, "codes >= 26 reached the C scoring"
        return fitness_call(self, codes)

    def checked_periodicity(codes, *args):
        assert max(codes, default=0) < 26, "codes >= 26 reached the C periodicity"
        return periodicity(codes, *args)

    with mock.patch.object(annealing.Fitness, "__call__", checked_fitness), \
            mock.patch.object(screens, "periodicity", checked_periodicity):
        yield


def run_analyzer(text, reading="auto"):
    """cipher_analyzer.analyze with its output captured (menu numbers not looked up)."""
    buffer = io.StringIO()
    with mock.patch.object(ca, "_launcher", return_value=None), contextlib.redirect_stdout(buffer):
        result = ca.analyze(text, reading)
    return result, buffer.getvalue()


class SymbolReadingTests(unittest.TestCase):
    def test_mixed_digits_and_letters_are_analysed_as_symbols(self):
        prepared = cp.prepare(MIXED)
        self.assertEqual(prepared.kind, "symbols")
        self.assertLessEqual(prepared.alphabet_size, 26)
        self.assertIn("->", prepared.mapping)
        self.assertIn("Substitution Solver", prepared.mapping)
        # The codes relabel the plaintext letters one to one: every statistic a
        # substitution does not change is the plaintext's, exactly.
        self.assertEqual(cp.ioc(prepared.codes), cp.ioc(PLAINTEXT))
        self.assertEqual(cp.adjacency(prepared.codes), cp.adjacency(PLAINTEXT))
        with guarded_c_scoring():
            result = cp.profile(MIXED)
            self.assertEqual(cp.run_instant_attacks(result), [])
        self.assertTrue(result.pathways[0].title.startswith("Simple substitution"), result.pathways[0].title)
        self.assertIn("simulated_annealing", [module for module, _ in result.pathways[0].tools])
        self.assertIsNone(result.stats['chi'])
        titles = " ".join(pathway.title for pathway in result.pathways)
        for rule in ("Playfair", "Bifid", "Hill"):
            self.assertNotIn(rule, titles)
            self.assertNotIn(rule, " ".join(what for what, _ in result.ruled_out))

    def test_figaro_example_is_no_longer_refused(self):
        self.assertIsNone(cp.profile(FIGARO, reading="letters"))     # 17 letters: too short, as before
        result = cp.profile(FIGARO)
        self.assertIsNotNone(result)
        self.assertEqual(result.length, 36)
        # word lengths come from the symbol words, digits included
        self.assertEqual(result.prepared.word_lengths, [1, 3, 6, 1, 1, 5, 2, 4, 4, 3, 2, 4])

    def test_more_than_26_symbols_is_homophonic(self):
        text = homophonic()
        prepared = cp.prepare(text)
        self.assertEqual(prepared.kind, "symbols")
        self.assertGreater(prepared.alphabet_size, 26)
        with guarded_c_scoring():
            result = cp.profile(text)
            self.assertEqual(cp.run_instant_attacks(result), [])
        self.assertTrue(result.pathways[0].title.startswith("Homophonic substitution"), result.pathways[0].title)
        self.assertEqual(result.pathways[0].tools[0][0], "simulated_annealing")
        self.assertEqual(result.stats['ioc'], sy.index_of_coincidence(prepared.codes))
        self.assertEqual(result.periods, [])
        evidence = " ".join(result.pathways[0].evidence)
        self.assertIn(f"1/{prepared.alphabet_size}", evidence)

    def test_few_symbols_point_to_fractionation(self):
        rng = random.Random(11)
        text = "".join(rng.choice("AB12CD34") for _ in range(200))
        result = cp.profile(text)
        self.assertEqual((result.prepared.kind, result.stats['distinct']), ("symbols", 8))
        self.assertTrue(result.flags['few_symbols'])
        self.assertTrue(result.pathways[0].title.startswith("Groups of symbols stand for letters"),
                        result.pathways[0].title)
        self.assertNotIn("Simple substitution: each symbol stands for one letter",
                         [pathway.title for pathway in result.pathways])

    def test_numbers_as_alphabet_positions(self):
        result = cp.profile(NUMBERS)
        self.assertEqual(result.prepared.tokens.digit_mode, "numbers")
        self.assertIsNotNone(result.numbers)
        titles = [pathway.title for pathway in result.pathways]
        self.assertTrue(any(title.startswith("Numbers stand for letters") for title in titles), titles)
        numbers_pathway = next(p for p in result.pathways if p.title.startswith("Numbers stand for letters"))
        self.assertEqual([module for module, _ in numbers_pathway.tools], ["caesar", "simulated_annealing"])
        best = cp.run_instant_attacks(result)[0]
        self.assertEqual(best.plaintext, codes_to_text(PLAINTEXT))
        self.assertTrue(best.key.startswith("A = 4"), best.key)
        self.assertTrue(cp.judge(best.fitness, result.refs).startswith("reads"))

    def test_clear_text_year_keeps_the_letter_reading(self):
        prepared = cp.prepare(CAESAR_WITH_YEAR)
        self.assertEqual(prepared.kind, "letters")
        self.assertEqual(prepared.ignored, 4)
        self.assertEqual(prepared.codes, text_to_codes(CAESAR))
        self.assertTrue(any("left out" in note for note in prepared.notes))
        best = cp.run_instant_attacks(cp.profile(CAESAR_WITH_YEAR))[0]
        self.assertEqual((best.method, best.plaintext), ("Caesar", codes_to_text(PLAINTEXT[:200])))
        self.assertEqual(cp.prepare(CAESAR_WITH_YEAR, "symbols").kind, "symbols")

    def test_letter_texts_keep_the_letter_reading(self):
        text = "Wkh vwrup kdg sdvvhg, dqg wkh jxlghv zhuh uhdgb! Zh vhw rxw dw gdzq; wkh vnb zdv fohdu."
        for reading in cp.READINGS:
            prepared = cp.prepare(text, reading)
            self.assertEqual((prepared.kind, prepared.codes, prepared.ignored), ("letters", text_to_codes(text), 0))
        self.assertEqual(cp.prepare("Écrivez à la Société").codes, text_to_codes("Ecrivez a la Societe"))

    def test_unknown_reading_is_refused(self):
        with self.assertRaises(ValueError):
            cp.prepare("ABC", "words")

    def test_regrouping_is_kept_unless_other_symbols_are_many(self):
        square = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
        plain = codes_to_text(PLAINTEXT[:80]).replace("J", "I")
        digits = "".join(f"{square.index(ch) // 5 + 1}{square.index(ch) % 5 + 1}" for ch in plain)
        self.assertEqual(cp.prepare(digits).kind, "regrouped")
        self.assertEqual(cp.prepare(digits + " XYZ").kind, "regrouped")            # 3 of 163: clear text
        mixed = digits + " " + " ".join(["WORDS"] * 6)                            # 30 of 190 symbols
        self.assertEqual(cp.prepare(mixed).kind, "symbols")
        self.assertEqual(cp.prepare(mixed, "letters").kind, "regrouped")         # the reading before symbols
        prepared = cp.prepare(mixed)
        reading, label = ca.other_reading(mock.Mock(prepared=prepared))
        self.assertEqual(reading, "letters")
        self.assertIn("regrouped", label)


class AnalyzerFrontEndTests(unittest.TestCase):
    def test_symbol_text_report(self):
        (p, report), output = run_analyzer(MIXED)
        self.assertIsNotNone(p)
        self.assertIn("->", output)
        self.assertIn("2. Symbol statistics", output)
        self.assertIn("not measured for symbols", output)
        self.assertIn("None applies", output)
        self.assertEqual(ca.relabelled_letters(p), codes_to_text(p.prepared.codes))
        self.assertEqual(ca.other_reading(p)[0], "letters")     # its A-P letters alone are 20 or more
        self.assertEqual(report.plain().count("1. What the text looks like"), 1)

    def test_homophonic_report_skips_letter_statistics(self):
        with guarded_c_scoring():
            (p, _), output = run_analyzer(homophonic())
        self.assertIsNotNone(p)
        self.assertIn("Index of coincidence over the", output)
        self.assertIn("Not measured: the column counts take at most 26 distinct symbols.", output)
        self.assertNotIn("Chi-sq", output)
        self.assertEqual(ca.other_reading(p)[0], "letters")
        self.assertIsNone(ca.relabelled_letters(p))

    def test_numbers_report_solves(self):
        (p, _), output = run_analyzer(NUMBERS)
        self.assertIn("Likely solved by Numbers as letters", output)

    def test_other_reading_round_trip(self):
        (p, _), _ = run_analyzer(CAESAR_WITH_YEAR)
        reading, label = ca.other_reading(p)
        self.assertEqual(reading, "symbols")
        self.assertIn("4 digit/sign", label)
        (q, _), _ = run_analyzer(CAESAR_WITH_YEAR, reading)
        self.assertEqual(q.prepared.kind, "symbols")
        self.assertEqual(ca.other_reading(q)[0], "letters")

    def test_too_short_symbol_text_shows_its_reading(self):
        (p, report), output = run_analyzer("1rc 175t6e 4 p")
        self.assertIsNone(p)
        self.assertIn("Read as", output)
        self.assertIn("symbols (letters, digits or signs)", output)


class LanguageTests(unittest.TestCase):
    def setUp(self):
        self.previous = os.environ.get(ng.LANGUAGE_ENV)
        ng.set_language("french")

    def tearDown(self):
        if self.previous is None:
            os.environ.pop(ng.LANGUAGE_ENV, None)
        else:
            os.environ[ng.LANGUAGE_ENV] = self.previous

    def test_references_come_from_the_french_corpus(self):
        corpus = text_to_codes(ng.language_corpus_path("french").read_text(encoding="ascii"))
        self.assertEqual(cp.reference_corpus(), corpus)
        refs = cp.references(200)
        self.assertEqual(refs['language'], "french")
        samples = cp.language_samples(200, cp.REFERENCE_SAMPLES, seed=200)
        self.assertTrue(all(corpus.find(sample) >= 0 for sample in samples[:20]))
        # The plaintext IoC reference is exactly the IoC of those French passages.
        self.assertEqual(refs['english_ioc'].values, sorted(cp.ioc(sample) for sample in samples))
        self.assertEqual(cp.fitness_function().scores, ng.load_ngram_scores(ng.default_ngram_path()).scores)
        self.assertIn("french", str(ng.default_ngram_path()))

    def test_caches_key_on_the_language(self):
        french = cp.references(150)
        ng.set_language("english")
        english = cp.references(150)
        self.assertEqual((french['language'], english['language']), ("french", "english"))
        self.assertNotEqual(french['english_ioc'].values, english['english_ioc'].values)
        self.assertNotEqual(cp.letter_frequencies("french"), cp.letter_frequencies("english"))
        self.assertIs(cp.letter_frequencies("english"), ng.ENGLISH_FREQUENCIES)

    def test_french_plaintext_reads_as_french(self):
        codes = text_to_codes(FRENCH)
        refs = cp.references(len(codes))
        self.assertEqual(cp.judge(cp.fitness_function()(codes), refs), "reads as French")
        result = cp.profile(FRENCH)
        self.assertEqual(result.pathways[0].strength, "solved")
        self.assertIn("French samples of this length", result.pathways[0].evidence[0])
        self.assertTrue(cp.judge(-50.0, refs).startswith("not"))
        self.assertEqual(cp.judge(-50.0, refs), "not French")

    def test_french_spacing_model(self):
        model = next(m for m in ng.available_spacing_models() if m.parent.name.lower() == "french")
        self.assertEqual(ca.spaced("LEVOYAGEURARRIVAAUVILLAGE"),
                         ng.add_spaces("LEVOYAGEURARRIVAAUVILLAGE", ng.load_spacing_model(model)))


if __name__ == "__main__":
    unittest.main()
