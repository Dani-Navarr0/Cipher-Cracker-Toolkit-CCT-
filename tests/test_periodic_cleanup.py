"""Tests for the periodic-area cleanup (tools 21-26 and 31-33).

The per-tool copies that were merged (get_alphabet, highlight_phrases, the
DummyUtils IoC and result writers, the Vigenere/Beaufort dictionary attack,
the Quagmire English table, autoclave's code converters and tool 32's crib
drag) are compared with test-only copies of the old code: results on A-Z
text must not change. Custom alphabets must still work in tools 22, 23 and
25, and the session language (CCT_LANGUAGE) must reach the default models.

Run: python -m unittest tests.test_periodic_cleanup -v
"""
import contextlib
import io
import os
import random
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import ngram_scoring as ns  # noqa: E402
from theme import GREEN, GREY, RED, RESET, YELLOW  # noqa: E402

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KRYPTOS = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
IJ = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
SPANISH = "ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
TEXT = ("It was the best of times and the worst of times, and nobody in the small town by the river knew "
        "what would happen next. The old ferryman said that the water had been rising for three days and "
        "that the bridge would not stand another night. So the people gathered their animals and their "
        "children and walked slowly up the hill toward the church, where the bells were already ringing "
        "and the lamps had been lit in every window.")
ODD = "Café déjà-vu: straße, ıſ ﬆ 42! "
FRENCH = "french" in ns.languages()
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def periodic_encrypt(text, key, alphabet, rule):
    """Encrypt the characters whose upper case is in the alphabet (last index of a repeat)."""
    index_of = {char: i for i, char in enumerate(alphabet)}
    out, j = [], 0
    for char in text:
        upper = char.upper()
        if upper in index_of:
            out.append(alphabet[rule(index_of[upper], index_of[key[j % len(key)]], len(alphabet))])
            j += 1
        else:
            out.append(char)
    return "".join(out)


def vigenere_encrypt(text, key, alphabet=ALPHABET):
    return periodic_encrypt(text, key, alphabet, lambda p, k, m: (p + k) % m)


def beaufort_encrypt(text, key, alphabet=ALPHABET):
    return periodic_encrypt(text, key, alphabet, lambda p, k, m: (k - p) % m)


def gronsfeld_encrypt(text, key, alphabet=ALPHABET):
    out, j = [], 0
    for char in text:
        upper = char.upper()
        if upper in alphabet:
            out.append(alphabet[(alphabet.index(upper) + int(key[j % len(key)])) % len(alphabet)])
            j += 1
        else:
            out.append(char)
    return "".join(out)


def captured(function, *args, answers=None, **kwargs):
    """(return value, stdout without colour codes) of function, with scripted input()."""
    buffer = io.StringIO()
    patcher = mock.patch("builtins.input", side_effect=list(answers)) if answers is not None else contextlib.nullcontext()
    with patcher, contextlib.redirect_stdout(buffer):
        result = function(*args, **kwargs)
    return result, buffer.getvalue()


def plain_text(output):
    return _ANSI.sub("", output)


# ------------------------------------------------------------------ test-only copies of the removed code

OLD_ENGLISH = [8.12, 1.49, 2.71, 4.32, 12.02, 2.30, 2.03, 5.92, 7.31, 0.10, 0.69, 3.98, 2.61,
               6.95, 7.68, 1.82, 0.11, 6.02, 6.28, 9.10, 2.88, 1.11, 2.09, 0.17, 2.11, 0.07]


def old_get_alphabet(alphabet_str):
    alphabet = alphabet_str.upper()
    return alphabet, {char: i for i, char in enumerate(alphabet)}


def old_calculate_ioc(text):
    """DummyUtils.calculate_ioc of vigenere, beaufort, porta and Gronsfeld."""
    text = ''.join(filter(str.isalpha, text.upper()))
    n = len(text)
    if n < 2:
        return 0.0
    freqs = {}
    for char in text:
        freqs[char] = freqs.get(char, 0) + 1
    return sum(count * (count - 1) for count in freqs.values()) / (n * (n - 1))


def old_highlight_phrases(text, phrases):
    """vigenere / beaufort / porta.highlight_phrases."""
    highlighted = text.lower()
    if not phrases:
        return highlighted
    for phrase in phrases:
        phrase_lower = phrase.lower().replace(" ", "")
        highlighted = highlighted.replace(phrase_lower, f"{RED}{phrase_lower}{RESET}")
    return highlighted


def old_gronsfeld_highlight(text, phrases):
    """Gronsfeld.highlight_phrases (phrases keep their spaces)."""
    highlighted = text.lower()
    for phrase in phrases:
        phrase_lower = phrase.lower()
        highlighted = highlighted.replace(phrase_lower, f"{RED}{phrase_lower}{RESET}")
    return highlighted


def old_save_results(results, filename, title, score_label, key_length_line):
    """DummyUtils.save_results_to_file of vigenere (key_length_line=True,
    'Fitness Score') and beaufort (False, 'N-gram Score')."""
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(f"{title}\n")
        f.write("=====================================\n\n")
        for result in results:
            f.write(f"Key: {result['key']}\n")
            if key_length_line and 'key_length' in result:
                f.write(f"Key Length: {result['key_length']}\n")
            if 'alphabet_used' in result:
                f.write(f"Alphabet: {result['alphabet_used']}\n")
            if 'ioc' in result:
                f.write(f"IoC Score: {result.get('ioc', 0):.4f}\n")
            if 'bigram_score' in result:
                f.write(f"{score_label}: {result.get('bigram_score', 0):.2f}\n")
            if result.get('is_phrase_match'):
                f.write(f"Matched Phrases: {', '.join(result.get('matched_phrases', []))}\n")
            f.write(f"Plaintext: {result['plaintext']}\n")
            f.write("-" * 20 + "\n")


def old_dictionary_attack_results(decrypt, wordlist, ciphertext, alphabet_str, model, config):
    """The results (not the printing) of vigenere/beaufort.run_dictionary_attack
    before they were merged into attack_support.dictionary_attack."""
    import attack_support
    from kasiski import analyze_kasiski
    phrases = config.get('target_phrases', [])
    min_ioc, max_ioc = config.get('min_ioc', 0.065), config.get('max_ioc', 0.070)
    allowed = config.get('allowed_lengths', None)
    results = []
    if config.get('use_kasiski'):
        with contextlib.redirect_stdout(io.StringIO()):
            lengths = analyze_kasiski(ciphertext)
        if lengths:
            allowed = lengths[:3]
    for key in config.get('specific_keys', []):
        results.append(attack_support.make_result(key, decrypt(ciphertext, key, alphabet_str), model, phrases))
    words = attack_support.load_dictionary(wordlist, alphabet_str, allowed_lengths=allowed)
    if words:
        with contextlib.redirect_stdout(io.StringIO()):
            results.extend(attack_support.run_batches(decrypt, words, ciphertext, alphabet_str, phrases, model,
                                                      min_ioc, max_ioc))
    return attack_support.sort_results(results)


def old_running_key_crib_drag(ciphertext, crib):
    """running_key.crib_drag before it used crib_drag.key_fragment (its printed lines)."""
    ciphertext_chars = [c for c in ciphertext.upper() if c.isalpha()]
    crib_chars = [c for c in crib.upper() if c.isalpha()]
    lines = []
    if len(crib_chars) > len(ciphertext_chars):
        return [f"{RED}Crib is longer than ciphertext!{RESET}"]
    for offset in range(len(ciphertext_chars) - len(crib_chars) + 1):
        snippet = "".join(chr((ord(ciphertext_chars[offset + i]) - 65 - (ord(crib_chars[i]) - 65) + 26) % 26 + 65)
                          for i in range(len(crib_chars)))
        lines.append(f"Offset {offset:>3}: {GREEN}{snippet}{RESET}")
    return lines


def old_to_codes(text):
    return bytes(ord(ch) - 65 for ch in text.upper() if "A" <= ch <= "Z")


def old_to_text(codes):
    return "".join(ALPHABET[c] for c in codes)


def model(size):
    return ns.load_ngram_scores(ns.resolve_ngram_path(size))


# ------------------------------------------------------------------ merged helpers

class MergedHelperTests(unittest.TestCase):
    def test_get_alphabet_is_shared_and_unchanged(self):
        import attack_support
        for alphabet in (ALPHABET, "kryptosabcdefghijlmnquvwxz", DIGITS, SPANISH, "KRYPTOSABCDEFGHIJKLMNQUVWXZ", "ßa"):
            self.assertEqual(attack_support.get_alphabet(alphabet), old_get_alphabet(alphabet), alphabet)
        # cached: one dictionary per alphabet string
        self.assertIs(attack_support.get_alphabet(KRYPTOS), attack_support.get_alphabet(KRYPTOS))

    def test_decrypt_functions_unchanged(self):
        """decrypt_vigenere / decrypt_beaufort / decrypt_porta against the old
        formulas, on A-Z, keyed, digit and Spanish alphabets."""
        import beaufort
        import porta
        import vigenere
        rng = random.Random(1)
        for alphabet in (ALPHABET, KRYPTOS, DIGITS, SPANISH, IJ):
            letters, index_of = old_get_alphabet(alphabet)
            m = len(letters)
            for _ in range(15):
                key = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 9)))
                text = ODD + TEXT[rng.randrange(200):][:90] + " 1867 ÑJ"
                shifts = [index_of[k] for k in key.upper() if k in index_of]
                for decrypt, formula in ((vigenere.decrypt_vigenere, lambda c, k: (c - k) % m),
                                         (beaufort.decrypt_beaufort, lambda c, k: (k - c) % m)):
                    expected, j = [], 0
                    for char in text:
                        if char.upper() in index_of:
                            expected.append(letters[formula(index_of[char.upper()], shifts[j % len(shifts)])].lower())
                            j += 1
                        else:
                            expected.append(char.lower())
                    self.assertEqual(decrypt(text, key, alphabet), "".join(expected), (alphabet, key))
                if m % 2 == 0:
                    half, expected, j = m // 2, [], 0
                    for char in text:
                        if char.upper() in index_of:
                            c, s = index_of[char.upper()], shifts[j % len(shifts)] // 2
                            p = ((c + s) % half) + half if c < half else (c - half - s) % half
                            expected.append(letters[p].lower())
                            j += 1
                        else:
                            expected.append(char.lower())
                    self.assertEqual(porta.decrypt_porta(text, key, alphabet), "".join(expected), (alphabet, key))

    def test_highlight_phrases_matches_the_old_copies(self):
        from attack_support import highlight_phrases
        texts = [TEXT, ODD + TEXT[:60], "AT DAWN at dawn atdawn", ""]
        phrase_lists = [[], ["the best"], ["THE", "river"], ["at dawn"], ["Café"], ["e", "ee"]]
        for text in texts:
            for phrases in phrase_lists:
                self.assertEqual(highlight_phrases(text, phrases), old_highlight_phrases(text, phrases))
                self.assertEqual(highlight_phrases(text, phrases, ignore_spaces=False),
                                 old_gronsfeld_highlight(text, phrases))
        self.assertEqual(highlight_phrases("Abc", None), "abc")

    def test_ioc_is_the_shared_text_ioc(self):
        import Gronsfeld
        from utils.utils import calculate_ioc
        self.assertIs(Gronsfeld.utils.calculate_ioc, calculate_ioc)     # tests/test_c_periodic.py uses this name
        for text in (TEXT, ODD, ODD + TEXT, "a", "", "1867 +=", "ÉÉée", "ﬆ ß ı"):
            self.assertEqual(calculate_ioc(text), old_calculate_ioc(text), text)

    def test_result_files_match_the_old_writers(self):
        import attack_support
        import beaufort
        import vigenere
        annealed = {'key': 'LANTERN', 'key_length': 7, 'plaintext': 'it was the best', 'bigram_score': 231.456,
                    'ioc': 0.0685, 'alphabet_used': ALPHABET}
        others = [{'key': 'KEY', 'plaintext': 'abc', 'ioc': 0.01, 'bigram_score': 250.0, 'is_phrase_match': True,
                   'matched_phrases': ['THE', 'BEST'], 'alphabet_used': KRYPTOS},
                  {'key': 'ONLY', 'plaintext': 'direct decryption', 'alphabet_used': ALPHABET}]
        # Only tool 22's annealing results carry a key length (and tool 22's writer printed it).
        without_length = {k: v for k, v in annealed.items() if k != 'key_length'}
        cases = ((vigenere, "Fitness Score", True, [annealed] + others),
                 (beaufort, "N-gram Score", False, [without_length] + others))
        with tempfile.TemporaryDirectory() as folder:
            for module, label, key_length_line, results in cases:
                new, old = os.path.join(folder, "new.txt"), os.path.join(folder, "old.txt")
                _, output = captured(attack_support.save_results, results, new, module.RESULTS_TITLE, label)
                old_save_results(results, old, module.RESULTS_TITLE, label, key_length_line)
                with open(new, encoding="utf-8") as a, open(old, encoding="utf-8") as b:
                    self.assertEqual(a.read(), b.read(), module.__name__)
                self.assertIn("Results successfully saved to", output)
            # an unwritable path reports the error instead of raising
            _, output = captured(attack_support.save_results, others, folder, "T")
            self.assertIn("Error saving file", output)
        self.assertEqual(vigenere.RESULTS_TITLE, "Vigenere Cipher Brute-Force Results")
        self.assertEqual(beaufort.RESULTS_TITLE, "Beaufort Cipher Brute-Force Results")

    def test_quagmire_uses_the_shared_english_table(self):
        import keyword_periodic as kp
        self.assertEqual(list(ns.ENGLISH_FREQUENCIES), OLD_ENGLISH)
        self.assertEqual(kp.EXPECTED, [f / 100 for f in OLD_ENGLISH])

    def test_autoclave_code_converters(self):
        import autoclave
        self.assertIs(autoclave.to_codes, ns.text_to_codes)
        self.assertIs(autoclave.to_text, ns.codes_to_text)
        for text in (TEXT, ODD, "abcXYZ", "ı ſ ﬆ ß", "", "Ünïcödé 123", "İstanbul", "ǅ ǈ ǋ ǲ", "ﬀ ﬁ ﬂ ﬃ"):
            self.assertEqual(autoclave.to_codes(text), old_to_codes(text), text)
        for codes in ([0, 25, 3], b"\x00\x01\x19", bytearray(b"\x07"), [], list(range(26))):
            self.assertEqual(autoclave.to_text(codes), old_to_text(codes))
        self.assertEqual(autoclave.decrypt_autokey("QNXEPVYTWTWP", "QUEENLY"), "ATTACKATDAWN")

    def test_running_key_crib_drag_uses_tool_33(self):
        import running_key
        cipher = vigenere_encrypt(TEXT[:120], "CALLMEISHMAELSOMEYEARSAGO" * 5)
        for crib in ("the", "FERRYMAN", "best of", "Café", "x" * 200):
            _, output = captured(running_key.crib_drag, cipher, crib)
            lines = output.splitlines()
            expected = old_running_key_crib_drag(cipher, crib)
            if len(expected) == 1 and "longer" in expected[0]:
                self.assertEqual(lines, expected)
            else:
                self.assertEqual(lines[5:], expected, crib)     # after the section heading and its rule

    def test_removed_duplicates_are_gone(self):
        import Gronsfeld
        import beaufort
        import keyword_periodic
        import porta
        import running_key
        import vigenere
        gone = ("DummyUtils", "get_alphabet", "highlight_phrases", "load_bigram_frequencies", "calculate_bigram_score",
                "contains_all_phrases", "load_dictionary", "ngram_path", "data_dir")
        for module in (vigenere, beaufort, porta):
            for name in gone:
                self.assertFalse(hasattr(module, name), f"{module.__name__}.{name}")
        for name in ("DummyUtils", "ngram_path", "data_dir"):
            self.assertFalse(hasattr(Gronsfeld, name), f"Gronsfeld.{name}")
        self.assertFalse(hasattr(keyword_periodic, "ENGLISH"))
        self.assertFalse(hasattr(running_key, "string"))

    def test_one_alphabet_limit(self):
        import attack_support
        import periodic_solver
        self.assertIs(attack_support.MAX_ALPHABET, periodic_solver.MAX_ALPHABET)
        self.assertEqual(periodic_solver.MAX_ALPHABET, 256)


# ------------------------------------------------------------------ tools 22 and 23 (dictionary attack)

class DictionaryAttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = model(5)

    def check_same_as_before(self, module, decrypt, cipher, alphabet, config):
        got, output = captured(module.run_dictionary_attack, cipher, alphabet, self.model, dict(config))
        expected = old_dictionary_attack_results(decrypt, ns.word_list_path(module.dictionary_path), cipher, alphabet, self.model,
                                                 dict(config))
        self.assertEqual(got, expected, (module.__name__, alphabet))
        return got, plain_text(output)

    def test_vigenere_and_beaufort_results_unchanged(self):
        import beaufort
        import vigenere
        for module, decrypt, encrypt in ((vigenere, vigenere.decrypt_vigenere, vigenere_encrypt),
                                         (beaufort, beaufort.decrypt_beaufort, beaufort_encrypt)):
            cipher = encrypt(TEXT, "LANTERN")
            got, output = self.check_same_as_before(module, decrypt, cipher, ALPHABET, {
                'target_phrases': ["NOBODY"], 'specific_keys': ["LANTERN", "WRONG"], 'allowed_lengths': [7]})
            self.assertEqual(got[0]['key'], "LANTERN")
            self.assertTrue(got[0]['is_phrase_match'])
            self.assertIn("Rank #1: Key: LANTERN (Phrase Match)", output)
            self.assertIn("Phrase match found with specific key: LANTERN", output)
            self.assertNotIn("Phrase match found with specific key: WRONG", output)
            self.assertEqual(got[0]['matched_phrases'], ["NOBODY"])

    def test_custom_alphabets_still_work(self):
        """Tools 22 and 23 with a keyed, a letters+digits and a Spanish alphabet."""
        import beaufort
        import vigenere
        cases = ((vigenere, vigenere.decrypt_vigenere, vigenere_encrypt, KRYPTOS),
                 (vigenere, vigenere.decrypt_vigenere, vigenere_encrypt, DIGITS),
                 (beaufort, beaufort.decrypt_beaufort, beaufort_encrypt, SPANISH),
                 (beaufort, beaufort.decrypt_beaufort, beaufort_encrypt, DIGITS))
        for module, decrypt, encrypt, alphabet in cases:
            cipher = encrypt(ODD + TEXT + " 1867", "LANTERN", alphabet)
            got, _ = self.check_same_as_before(module, decrypt, cipher, alphabet, {'allowed_lengths': [7]})
            self.assertEqual(got[0]['key'], "LANTERN", (module.__name__, alphabet))
            self.assertEqual(got[0]['plaintext'], decrypt(cipher, "LANTERN", alphabet))

    def test_kasiski_filter(self):
        import vigenere
        cipher = vigenere_encrypt(TEXT + " " + TEXT, "LANTERN")
        got, output = self.check_same_as_before(vigenere, vigenere.decrypt_vigenere, cipher, ALPHABET,
                                                {'use_kasiski': True})
        self.assertIn("Filtering dictionary to words of length:", output)
        self.assertEqual(got[0]['key'], "LANTERN")

    def test_porta_dictionary_attack(self):
        import porta
        cipher = periodic_encrypt(TEXT, "LANTERN", ALPHABET, porta.porta_rule)
        got, output = captured(porta.run_dictionary_attack, cipher, ALPHABET, self.model,
                               {'allowed_lengths': [7], 'target_phrases': ["nobody"]})
        self.assertEqual(porta.decrypt_porta(cipher, got[0]['key'], ALPHABET), TEXT.lower())
        self.assertIn(f"{RED}nobody{RESET}", output)       # shown text: its first 100 characters


# ------------------------------------------------------------------ annealing and default models

class AnnealingAndModelTests(unittest.TestCase):
    def test_vigenere_default_model_follows_the_session_language(self):
        import vigenere
        config = {'min_key_length': 7, 'max_key_length': 7, 'starting_temp': 20.0, 'cooling_rate': 0.9,
                  'steps_per_temp': 300, 'runs': 1}
        cipher = vigenere_encrypt(TEXT, "LANTERN")
        with mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"}):
            random.seed(3)
            results, output = captured(vigenere.run_simulated_annealing_attack, cipher, ALPHABET, None, dict(config))
        self.assertIn(f"Loading N-gram model from: {ns.DEFAULT_NGRAM_PATH.name}", plain_text(output))
        self.assertEqual(results[0]['key'], "LANTERN")
        if FRENCH:
            with mock.patch.dict(os.environ, {"CCT_LANGUAGE": "french"}):
                _, output = captured(vigenere.run_simulated_annealing_attack, cipher, ALPHABET, None, dict(config))
            self.assertIn(f"Loading N-gram model from: {ns.available_language_models()['french'].name}",
                          plain_text(output))

    def test_annealing_with_custom_alphabets(self):
        """Tool 23 on letters+digits and tool 25 on an I/J-merged alphabet."""
        import Gronsfeld
        import beaufort
        random.seed(4)
        cipher = beaufort_encrypt(TEXT, "LANTERN", DIGITS)
        results, _ = captured(beaufort.run_simulated_annealing_attack, cipher, DIGITS, model(4),
                              {'key_length': 7, 'iterations': 40_000, 'restarts': 2})
        self.assertEqual(results[0]['key'], "LANTERN")
        random.seed(5)
        cipher = gronsfeld_encrypt(TEXT.replace("j", "i"), "31415", IJ)
        _, output = captured(Gronsfeld.run_simulated_annealing_attack, cipher, IJ,
                             {'key_length': 5, 'iterations': 30_000, 'restarts': 2, 'scoring_mode': '1',
                              'ngram_size': 4})
        self.assertIn("Rank #1: Key: 31415", plain_text(output))

    def test_gronsfeld_model_choice(self):
        import Gronsfeld
        cipher = gronsfeld_encrypt(TEXT, "31415")
        base = {'key_length': 5, 'iterations': 2_000, 'restarts': 1, 'scoring_mode': '1'}
        english = {"CCT_LANGUAGE": "english"}
        cases = [({'ngram_size': 4}, english, ns.resolve_ngram_path(4)),
                 ({}, english, ns.DEFAULT_NGRAM_PATH),
                 ({'ngram_path': ns.resolve_ngram_path(3)}, english, ns.resolve_ngram_path(3))]
        if FRENCH:
            cases.append(({}, {"CCT_LANGUAGE": "french"}, ns.available_language_models()["french"]))
        for extra, environment, expected in cases:
            with mock.patch.dict(os.environ, environment), \
                    mock.patch.object(Gronsfeld, "load_ngram_scores", wraps=ns.load_ngram_scores) as spy:
                captured(Gronsfeld.run_simulated_annealing_attack, cipher, ALPHABET, dict(base, **extra))
            self.assertEqual(spy.call_args[0][0], expected, extra)

    @mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"})
    def test_gronsfeld_menu_uses_the_shared_model_picker(self):
        """Tool 25's annealing asks for the model with ngram_scoring.select_ngram_path:
        '4' is still the English 4-gram model; the run still finds the key."""
        import Gronsfeld
        random.seed(6)
        cipher = gronsfeld_encrypt(TEXT, "31415")
        with mock.patch.object(Gronsfeld, "load_ngram_scores", wraps=ns.load_ngram_scores) as spy:
            _, output = captured(Gronsfeld.run, answers=[cipher, "", "3", "5", "1", "4", "30000", "4"])
        self.assertEqual(spy.call_args_list[-1][0][0], ns.resolve_ngram_path(4))
        output = plain_text(output)
        self.assertIn("N-gram model (language of the plaintext):", output)
        self.assertIn("Rank #1: Key: 31415", output)
        # a letters+digits alphabet (Gronsfeld.run upper-cases the ciphertext it reads)
        cipher = gronsfeld_encrypt(TEXT + " 1867", "314", DIGITS)
        _, output = captured(Gronsfeld.run, answers=[cipher, DIGITS, "2", "3", "river", "4"])
        self.assertIn("Rank #1: Key: 314", plain_text(output))

    @mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"})
    def test_tool_menus_still_run(self):
        """Tools 22-24 menus end to end with scripted answers (A-Z text)."""
        import beaufort
        import porta
        import vigenere
        random.seed(8)
        cipher = vigenere_encrypt(TEXT, "LANTERN")
        _, output = captured(vigenere.run, answers=["1", cipher, "", "1", "LANTERN", "N",
                                                    "3", "7", "4", "", "0.9", "300", "2", "", "n", "N", "Q"])
        output = plain_text(output)
        self.assertIn(TEXT.lower(), output)
        self.assertIn("Key:           LANTERN (Length: 7)", output)
        cipher = beaufort_encrypt(TEXT, "LANTERN")
        _, output = captured(beaufort.run, answers=["1", cipher, "", "2", "", "", "", "", "7", "N", "Q"])
        self.assertIn("Rank #1: Key: LANTERN", plain_text(output))
        cipher = periodic_encrypt(TEXT, "LANTERN", ALPHABET, porta.porta_rule)
        _, output = captured(porta.run, answers=["1", cipher, "1", "LANTERN", "Q"])
        self.assertIn(TEXT.lower(), plain_text(output))


# ------------------------------------------------------------------ verdicts and the session language

class VerdictAndLanguageTests(unittest.TestCase):
    def test_verdict_colours_use_the_prefix(self):
        """Tools 21, 26 and 31 colour by judge()'s prefix, whatever the language name."""
        import autoclave
        import cipher_profile as cp
        rows = [(100.0, "plaintext", "vigenere", [10, 4], bytearray(b"\x00\x01\x02"))] * 3
        for verdict, colour in (("reads as French", GREEN), ("partly French", YELLOW), ("not French", GREY),
                                ("reads as English", GREEN), ("partly English", YELLOW), ("not English", GREY)):
            with mock.patch.object(cp, "judge", return_value=verdict):
                _, output = captured(autoclave.show_ranked, rows, 100, limit=1)
            self.assertIn(f"{colour}[{verdict}]{RESET}", output)

    @mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"})
    def test_auto_solver_verdicts(self):
        import cipher_profile as cp
        import vigenere_auto_solver
        cipher = vigenere_encrypt(TEXT, "LEMON")
        for verdict, solved in (("reads as French", True), ("partly French", False), ("not French", False)):
            with mock.patch.object(cp, "judge", return_value=verdict):
                _, output = captured(vigenere_auto_solver.run, answers=[cipher, ""])
            self.assertIn(f"[{verdict}]", output)
            self.assertEqual("Not solved." in output, not solved, verdict)
        _, output = captured(vigenere_auto_solver.run, answers=[cipher, ""])
        output = plain_text(output)
        self.assertIn("judged against 340-letter English and shuffled text", output)
        self.assertIn("Vigenere, period 5, key LEMON", output)
        self.assertIn("[reads as English]", output)

    def test_crib_drag_model_follows_the_session_language(self):
        import crib_drag
        cipher = "".join(c for c in vigenere_encrypt(TEXT, "KRYPTOS").upper() if "A" <= c <= "Z")
        with mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"}):
            self.assertEqual(crib_drag.scoring_model().path, ns.resolve_ngram_path(3).resolve())
            rows = crib_drag.drag(cipher, "FERRYMAN")
            _, output = captured(crib_drag.run, answers=[cipher, "the", "", "n"])
        self.assertEqual(rows, crib_drag.drag(cipher, "FERRYMAN", model=model(3)))
        self.assertIn("Most English-looking key fragments", plain_text(output))
        self.assertNotIn("cannot be ranked", output)
        if FRENCH:
            with mock.patch.dict(os.environ, {"CCT_LANGUAGE": "french"}):
                self.assertEqual(crib_drag.scoring_model().path, ns.available_language_models()["french"].resolve())
                _, output = captured(crib_drag.run, answers=[cipher, "the", "", "n"])
            output = plain_text(output)
            self.assertIn("Most French-looking key fragments", output)
            self.assertIn("A crib shorter than 5 letters cannot be ranked with the French 5-gram model", output)

    def test_quagmire_and_autokey_headings_name_the_language(self):
        import autoclave
        import keyword_periodic as kp
        qa, key = kp.keyword_alphabet("LIGHTHOUSE"), "SECRET"
        codes = ns.text_to_codes(TEXT)
        cipher = ns.codes_to_text(bytes(ord(qa[(qa.index(chr(65 + p)) + qa.index(key[i % 6])) % 26]) - 65
                                        for i, p in enumerate(codes)))
        with mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"}):
            _, output = captured(kp.run, answers=[cipher, "6", "3", "lighthouse"])
            _, autokey = captured(autoclave.run, answers=["1", ns.codes_to_text(autoclave.encrypt_codes(
                codes, autoclave.to_codes("KEYWORD"))), "8"])
        output, autokey = plain_text(output), plain_text(autokey)
        self.assertIn("(fitness: higher = more English)", output)
        self.assertIn("alphabet keyword LIGHTHOUSE", output)
        self.assertIn("key SECRET", output)
        self.assertIn("(higher fitness = more English)", autokey)
        self.assertIn("primer KEYWORD", autokey)


if __name__ == "__main__":
    unittest.main()
