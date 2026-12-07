"""Transposition, polygraphic and remaining solver tools (34, 41-45, 51-54,
61-62, 71-73, 82-83): the helpers merged into one canonical version, the
fixes for keys and cribs with characters outside the alphabet, the rail fence
that moves every symbol, verdicts in any language and the session language's
n-gram model.
Run: python -m unittest tests.test_transposition_cleanup -v"""
import contextlib
import importlib
import io
import math
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import native  # noqa: E402
import ngram_scoring as ns  # noqa: E402
import theme  # noqa: E402

NATIVE = native.available()
PLAIN = ("ITWASTHEBESTOFTIMESANDTHEWORSTOFTIMESANDNOBODYINTHESMALLTOWNBYTHERIVERKNEWWHATWOULDHAPPENNEXTTHEOLD"
         "FERRYMANSAIDTHATTHEWATERHADBEENRISINGFORTHREEDAYSANDTHATTHEBRIDGEWOULDNOTSTANDANOTHERNIGHTSOTHEPEOPLE"
         "GATHEREDTHEIRANIMALSANDTHEIRCHILDRENANDWALKEDSLOWLYUPTHEHILLTOWARDTHECHURCH")
# The English letter table that layered, hill, gromark_solver and others each held a copy of.
OLD_ENGLISH = [8.12, 1.49, 2.71, 4.32, 12.02, 2.30, 2.03, 5.92, 7.31, 0.10, 0.69, 3.98, 2.61,
               6.95, 7.68, 1.82, 0.11, 6.02, 6.28, 9.10, 2.88, 1.11, 2.09, 0.17, 2.11, 0.07]


def run_menu(module, answers):
    """stdout of ``module.run()`` answering its prompts with ``answers``."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), mock.patch("builtins.input", side_effect=list(answers)):
        module.run()
    return out.getvalue()


@contextlib.contextmanager
def session_language(name):
    saved = os.environ.get(ns.LANGUAGE_ENV)
    ns.set_language(name)
    try:
        yield
    finally:
        if saved is None:
            os.environ.pop(ns.LANGUAGE_ENV, None)
        else:
            os.environ[ns.LANGUAGE_ENV] = saved


class MergedHelperTests(unittest.TestCase):
    def test_order_to_keyword_above_36_columns_gives_the_old_columnar_labels(self):
        import columnar_transposition as ct
        from transposition_core import KEY_LABELS, keyword_order, order_to_keyword
        rng = random.Random(1)
        for width in (2, 6, 36, 37, 40, 64):
            order = rng.sample(range(width), width)
            old = [""] * width                  # the former columnar_transposition.order_to_key
            for rank, column in enumerate(order):
                old[column] = KEY_LABELS[rank] if width <= len(KEY_LABELS) else chr(0x100 + rank)
            key = order_to_keyword(order)
            self.assertEqual(key, "".join(old), width)
            self.assertEqual(keyword_order(key), order, width)
            self.assertEqual(ct.key_order(key), tuple(order), width)

    def test_rail_order_matches_the_former_rail_fence_order(self):
        import rail_fence
        for n in (12, 13, 31, 97):
            for rails in range(2, n):
                cycle = 2 * (rails - 1)                  # the former transposition_families.rail_fence_order
                rail_of = [min(i % cycle, cycle - i % cycle) for i in range(n)]
                old = [i for rail in range(rails) for i in range(n) if rail_of[i] == rail]
                self.assertEqual(rail_fence.rail_order(n, rails), old, (n, rails))

    def test_one_english_letter_table(self):
        import gromark_solver as g
        import hill
        import layered
        self.assertEqual(list(ns.ENGLISH_FREQUENCIES), OLD_ENGLISH)
        self.assertIs(layered.ENGLISH_FREQUENCIES, ns.ENGLISH_FREQUENCIES)
        self.assertIs(hill.ENGLISH_PERCENT, ns.ENGLISH_FREQUENCIES)
        self.assertEqual(g.LOGP, [math.log(f / 100) for f in OLD_ENGLISH])

    def test_local_ioc_copies_are_the_shared_one(self):
        from utils.utils import calculate_ioc

        def old_ioc(text):                           # the body the four copies had
            text = "".join(filter(str.isalpha, text.upper()))
            n = len(text)
            if n < 2:
                return 0.0
            counts = {ch: text.count(ch) for ch in set(text)}
            return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))
        for name in ("Scytale", "columnar_transposition", "permutation_solver", "hill"):
            self.assertIs(importlib.import_module(name).calculate_ioc, calculate_ioc, name)
        for text in ("", "A", PLAIN, "Le café — 175 été!", "abcABC123+=", PLAIN.lower()):
            self.assertEqual(calculate_ioc(text), old_ioc(text), text)

    def test_two_layer_statistics(self):
        import cipher_profile as cp
        import symbols
        import two_layer
        self.assertIs(two_layer.index_of_coincidence, symbols.index_of_coincidence)
        rng = random.Random(4)
        for n in (0, 1, 2, 50, 333):
            codes = bytes(rng.randrange(26) for _ in range(n))
            self.assertEqual(symbols.index_of_coincidence(codes), cp.ioc(codes))
        codes = ns.text_to_codes(PLAIN)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            two_layer.print_hints(codes)
        old_chi = sum((codes.count(c) - OLD_ENGLISH[c] * len(codes) / 100) ** 2 / (OLD_ENGLISH[c] * len(codes) / 100)
                      for c in range(26))
        self.assertIn(f"{cp.ioc(codes):.4f}", out.getvalue())
        self.assertIn(f"{old_chi:.0f}", out.getvalue())

    def test_playfair_crib_check_is_the_shared_one(self):
        import attack_support
        import playfair
        self.assertIs(playfair.contains_all_phrases, attack_support.contains_all_phrases)

    def test_result_writers_keep_their_formats(self):
        import columnar_transposition as ct
        import Scytale
        rows = [{'key': 'ZEBRAS', 'ioc': 0.0661, 'bigram_score': 42.5, 'plaintext': 'HELLO'}]
        with tempfile.TemporaryDirectory() as folder:
            for module, title in ((ct, "Columnar Transposition Brute-Force Results"),
                                  (Scytale, "Scytale Cipher Brute-Force Results")):
                path = os.path.join(folder, "out.txt")
                with contextlib.redirect_stdout(io.StringIO()):
                    module.save_results_to_file(rows, path)
                with open(path, encoding="utf-8") as handle:
                    lines = handle.read().splitlines()
                self.assertEqual(lines[0], title)
                self.assertIn("IoC Score: 0.0661", lines)
                self.assertIn("N-gram Score: 42.50", lines)
                self.assertIn("Decrypted: HELLO", lines)

    def test_matrix_readings(self):
        mg = importlib.import_module("Matrix Generator")
        matrix = mg.create_matrix("ABCDEFGHIJKL", 3, 4)
        self.assertEqual(mg.read_matrix_columns(matrix, 3, 4), "AEIBFJCGKDHL")
        self.assertEqual(mg.read_matrix_columns_reverse(matrix, 3, 4), "DHLCGKBFJAEI")


class AlphabetFilterTests(unittest.TestCase):
    """Keys, cribs and texts keep only the letters of the alphabet in use (they
    used str.isalpha, so an accented letter crashed or entered the alphabet)."""

    def test_bifid_drops_accented_letters_and_digits(self):
        import bifid
        cipher = bifid.encrypt_bifid("Le café de l'été, 1975", "CLÉ 2")      # used to raise KeyError
        self.assertEqual(cipher, bifid.encrypt_bifid("LECAFDELT", "CL"))
        self.assertEqual(bifid.decrypt_bifid(cipher + "É", "CLÉ"), "LECAFDELT")
        to_coord, _ = bifid.build_square("ÉCOLE")
        self.assertEqual(sorted(to_coord), sorted(bifid.SQUARE_ALPHABET))

    def test_bifid_letters_unchanged(self):
        import bifid
        square = "KEYWORDABCFGHILMNPQSTUVXZ"                 # reference: whole-text Bifid, J = I
        text = PLAIN[:60].replace("J", "I")
        seq = [square.index(ch) // 5 for ch in text] + [square.index(ch) % 5 for ch in text]
        expected = "".join(square[seq[2 * k] * 5 + seq[2 * k + 1]] for k in range(len(text)))
        self.assertEqual(bifid.encrypt_bifid(PLAIN[:60], "KEYWORD"), expected)
        self.assertEqual(bifid.decrypt_bifid(expected, "keyword"), text)

    def test_gromark_keyword_outside_the_alphabet(self):
        import Gromark_transposition as gt
        mixed = gt.create_keyed_alphabet("AB1 C")
        self.assertEqual(sorted(mixed), sorted(gt.ALPHABET))           # was 28 symbols long
        self.assertEqual(mixed, gt.create_keyed_alphabet("ABC"))
        running = gt.generate_running_key("12345", 26)
        plain = gt.decrypt_gromark(gt.ALPHABET, mixed, running)         # used to raise IndexError
        self.assertEqual(len(plain), 26)
        self.assertEqual(gt.create_keyed_alphabet("ENIGMA"), "AJRXEBKSYGFPVIDOUMHQWNCLTZ")
        digits = gt.ALPHABET + "0123456789"
        self.assertEqual(sorted(gt.create_keyed_alphabet("KEY9", digits)), sorted(digits))

    def test_keyword_alphabet(self):
        import keyword_alphabet as ka
        self.assertEqual(ka.generate_keyword_alphabet("kryptos"), "KRYPTOSABCDEFGHIJLMNQUVWXZ")
        self.assertEqual(ka.generate_keyword_alphabet("Zébra 5"), ka.generate_keyword_alphabet("ZBRA"))
        for keyword in ("KRYPTOS", "Clé", "ÉTÉ", "123", "ß", ""):
            self.assertEqual(sorted(ka.generate_keyword_alphabet(keyword)), sorted(ka.DEFAULT_ALPHABET), keyword)

    def test_crib_keyword_and_known_plaintext(self):
        import crib_columnar_search as ccs
        self.assertEqual(ccs.keyed_alphabet("ZEBRAS"), "ZEBRASCDFGHIJKLMNOPQTUVWXY")
        self.assertEqual(ccs.keyed_alphabet("zÉbra-5s"), ccs.keyed_alphabet("ZBRAS"))
        self.assertEqual(sorted(ccs.keyed_alphabet("ÉTÉ")), sorted(ccs.crib.ALPHABET))
        self.assertEqual(ccs.parse_known("at?ack@3, K@9"),
                         [(2, "A"), (3, "T"), (5, "A"), (6, "C"), (7, "K"), (8, "K")])
        for crib in ("ÉTÉ@5", "STRAßE@1"):
            with self.assertRaises(ValueError) as error:     # was a KeyError in native/crib.value_table
                ccs.parse_known(crib)
            self.assertIn("A-Z", str(error.exception))

    def test_polybius_square_keeps_25_letters(self):
        import polybius
        square = polybius.build_polybius_square("CLÉ")      # 'É' used to push 'Z' out of the square
        self.assertEqual(sorted(square), sorted(polybius.SQUARE_ALPHABET))
        self.assertEqual(square, polybius.build_polybius_square("CL"))
        self.assertEqual(polybius.build_polybius_square("KEYJ")["I"], polybius.build_polybius_square("KEYI")["I"])

    def test_playfair_odd_count_counts_square_letters(self):
        import playfair_anneal as pa
        for text, odd in ((PLAIN[:60] + "É", False), (PLAIN[:61], True), (PLAIN[:60] + "J", True)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch("builtins.input", side_effect=EOFError):
                with self.assertRaises(EOFError):
                    pa.attack_interactive(text)
            self.assertEqual("Odd number of letters" in out.getvalue(), odd, text)

    def test_matrix_generator_writes_any_character(self):
        mg = importlib.import_module("Matrix Generator")
        text = "Ωμέγα—漢字€œ12"                               # outside the Windows code page cp1252 too
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "out.txt")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(mg.process_string(text, path))
            with open(path, encoding="utf-8") as handle:
                content = handle.read()
        self.assertIn(f"Input string: {text}", content)
        self.assertIn("Matrix dimensions: 3 rows x 4 columns", content)


class RailFenceSymbolTests(unittest.TestCase):
    """Tool 41 moves every character but whitespace and scores only the letters."""

    def test_prepare(self):
        import rail_fence
        self.assertEqual(rail_fence.prepare("We meet at 10:30, gate 4!"), ("WEMEETAT10:30,GATE4!", 12))
        self.assertEqual(rail_fence.prepare("WEARE DISCO\tVERED"), ("WEAREDISCOVERED", 15))
        self.assertEqual(rail_fence.prepare("wearediscovered"), ("WEAREDISCOVERED", 15))
        self.assertEqual(rail_fence.prepare("Straße 5"), ("Straße5", 5))      # 'SS' would shift the zig-zag

    def test_known_key_modes_move_digits_and_signs(self):
        import rail_fence
        plain = "MEETAT10:30BYTHEOLDBRIDGE,BRING2MAPS."
        cipher = rail_fence.encrypt_rail_fence(plain, 4, 1)
        spaced = " ".join(cipher[i:i + 6] for i in range(0, len(cipher), 6))
        self.assertIn(plain, run_menu(rail_fence, ["2", spaced, "4", "1"]))
        self.assertIn(cipher, run_menu(rail_fence, ["3", "Meet at 10:30 by the old bridge, bring 2 maps.", "4", "1"]))
        self.assertIn("Need at least 3 characters", run_menu(rail_fence, ["2", "1 2"]))

    @unittest.skipUnless(NATIVE, "C library not built")
    def test_ranking_keeps_symbols_in_place(self):
        import rail_fence
        plain = "".join(("IT WAS THE BEST OF TIMES, IT WAS THE WORST OF TIMES; 1859, C. DICKENS - A TALE OF TWO "
                         "CITIES. NOBODY IN THE SMALL TOWN BY THE RIVER KNEW WHAT WOULD HAPPEN NEXT: 42 HOUSES!").split())
        cipher = rail_fence.encrypt_rail_fence(plain, 5, 2)
        out = run_menu(rail_fence, ["1", cipher, "12"])
        lines = out.splitlines()
        first = next(i for i, line in enumerate(lines) if line.lstrip().startswith("1. "))
        self.assertIn("5 rails, offset 2", lines[first])
        self.assertEqual(lines[first + 1].strip(), plain)
        self.assertIn("are moved with the", out)

    @unittest.skipUnless(NATIVE, "C library not built")
    def test_plain_letters_rank_as_before(self):
        import cipher_profile as cp
        import rail_fence
        cipher = rail_fence.encrypt_rail_fence(PLAIN[:150], 6, 4)
        expected = rail_fence.rank_all(cipher, 12, cp.fitness_function())[:10]
        typed = " ".join(cipher[i:i + 5] for i in range(0, 150, 5)).lower()
        out = run_menu(rail_fence, ["1", typed, "12"])
        readings = [line.strip() for line in out.splitlines() if line.startswith("    ")]
        self.assertEqual(readings, [plain for *_, plain in expected])
        self.assertNotIn("are moved with the", out)


@unittest.skipUnless(NATIVE, "C library not built")
class VerdictTests(unittest.TestCase):
    """Verdicts are compared by their first word, so 'reads as French' counts as read."""

    def test_rail_fence_and_route_screen_colour_any_language(self):
        import rail_fence
        import transposition_screen as ts
        cipher = rail_fence.encrypt_rail_fence(PLAIN[:120], 5, 0)
        route = "".join(PLAIN[r * 8 + c] for c in range(8) for r in range(15))[::-1]
        with mock.patch("cipher_profile.judge", return_value="reads as French"):
            self.assertIn(f"{theme.GREEN} [reads as French]", run_menu(rail_fence, ["1", cipher, "6"]))
            self.assertIn(f"{theme.GREEN}[reads as French]", run_menu(ts, [route, "1"]))
        with mock.patch("cipher_profile.judge", return_value="partly French"):
            self.assertIn(f"{theme.YELLOW} [partly French]", run_menu(rail_fence, ["1", cipher, "6"]))

    def test_hill_not_solved_note_follows_the_verdict(self):
        import hill
        cipher = hill.encrypt_hill(PLAIN[:150], [[3, 3], [2, 5]])
        with mock.patch("cipher_profile.judge", return_value="reads as French"):
            self.assertNotIn("Not solved", run_menu(hill, ["1", cipher, "2"]))
        with mock.patch("cipher_profile.judge", return_value="not French"):
            self.assertIn("Not solved", run_menu(hill, ["1", cipher, "2"]))


@unittest.skipUnless(NATIVE and "french" in ns.languages(), "needs the C library and the French model")
class SessionLanguageTests(unittest.TestCase):
    """Every tool here scores with ngram_scoring.default_ngram_path(): English
    5-grams by default, the session language's model when one is set."""

    def test_english_is_the_default(self):
        import columnar_transposition as ct
        with session_language("english"):
            self.assertEqual(ct._model().path, ns.DEFAULT_NGRAM_PATH)

    def test_models_follow_the_session_language(self):
        import columnar_transposition as ct
        import hill
        import Scytale
        import two_layer
        from annealing import Fitness
        with session_language("french"):
            french = ns.default_ngram_path()
            self.assertIn("french", french.name)
            model = ns.load_ngram_scores(french)
            self.assertEqual(ct._model().path, french)
            cipher = "".join(PLAIN[r * 6 + c] for c in (3, 0, 5, 1, 4, 2) for r in range(20))
            with contextlib.redirect_stdout(io.StringIO()):
                best = ct.exhaustive_results(cipher, 6, [])[0]
            self.assertEqual(best['bigram_score'], ns.score_text(best['plaintext'], model))
            with contextlib.redirect_stdout(io.StringIO()):
                reading = Scytale.brute_force_scytale(cipher)[0]
            self.assertEqual(reading['bigram_score'], ns.score_text(reading['plaintext'], model))
            hill_cipher = hill.encrypt_hill(PLAIN[:120], [[3, 3], [2, 5]])
            found = hill.known_plaintext_candidates(hill_cipher, PLAIN[30:50], 2)[0]
            self.assertEqual(found['fitness'], Fitness(model, 0.5)(ns.text_to_codes(found['plaintext'])))

            seen = []
            real = ns.load_ngram_scores

            def spy(path=ns.DEFAULT_NGRAM_PATH):
                seen.append(Path(path))
                return real(path)
            import four_square as fq
            import fractionation_solver as fs
            with mock.patch.object(ns, "load_ngram_scores", spy):     # the worker entry points
                fq.solve(PLAIN[:100], 2000, seed=1)
                fs.solve(PLAIN[:100], 5, "bifid", 2000, seed=1)
            self.assertEqual(seen, [french, french])

            jobs = []
            settings = {'combos': [[("sub", None)]], 'restarts': 1, 'iterations': 1000}
            with mock.patch.object(two_layer, "measure_step_time", lambda job: jobs.append(job) or 1e-6), \
                    mock.patch("builtins.input", return_value="n"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(two_layer.execute(ns.text_to_codes(PLAIN), settings), [])
            self.assertEqual(jobs[0]['ngram_path'], str(french))


if __name__ == "__main__":
    unittest.main()
