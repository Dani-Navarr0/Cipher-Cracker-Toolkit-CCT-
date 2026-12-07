"""Tests for the shared helpers (utils/utils.py), tools 74 (modular_add_sub),
75 (xor) and 81 (text_formatter), and theme.strip_ansi.

Plain A-Z text must give exactly what it gave before: where a helper replaced
older code, that code is copied here as a "test-only reference" (it is not
part of the toolkit).
Run: python -m unittest tests.test_utils_cleanup -v
"""
import contextlib
import io
import os
import random
import re
import sys
import tempfile
import unittest
from collections import Counter
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import theme  # noqa: E402
from ngram_scoring import ENGLISH_FREQUENCIES  # noqa: E402
from utils import utils  # noqa: E402

TEXT = ("It was the best of times and the worst of times, and nobody in the small town by the river knew "
        "what would happen next. The old ferryman said that the water had been rising for three days and "
        "that the bridge would not stand another night.")
FIGARO = "N — 1rc 175t6e 4 p 87f5c 87 be68 b6ct 6cj 20 06rc."
POOL = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" * 2 + "    .,;:!?'-0123456789+=<>/"
        "éèàçÉÇœŒæÆßñüøıſﬁ²½ΑαЖжא中\t\u00a0\u2013\u2014")


def random_texts(count, seed):
    rng = random.Random(seed)
    texts = ["", " ", "1234", "!!!", "a", TEXT, TEXT.upper(), FIGARO, "Café déjà-vu: straße, ıſ ﬆ 42!"]
    return texts + ["".join(rng.choice(POOL) for _ in range(rng.randint(0, 250))) for _ in range(count)]


# ------------------------------------------------------------------ test-only references

REFERENCE_ENGLISH = {
    'E': 12.02, 'T': 9.10, 'A': 8.12, 'O': 7.68, 'I': 7.31, 'N': 6.95,
    'S': 6.28, 'R': 6.02, 'H': 5.92, 'D': 4.32, 'L': 3.98, 'U': 2.88,
    'C': 2.71, 'M': 2.61, 'F': 2.30, 'Y': 2.11, 'W': 2.09, 'G': 2.03,
    'P': 1.82, 'B': 1.49, 'V': 1.11, 'K': 0.69, 'X': 0.17, 'Q': 0.11,
    'J': 0.10, 'Z': 0.07}


def reference_analyze_frequency(text):
    """Test-only reference: utils.analyze_frequency before the cleanup."""
    red, yellow, grey, reset = theme.RED, theme.YELLOW, theme.GREY, theme.RESET
    out = f"\n{yellow}Frequency Analysis{reset}\n" + f"{grey}-{reset}" * 50 + "\n"
    text = text.upper()
    letter_count, total = {}, 0
    for char in text:
        if char.isalpha():
            letter_count[char] = letter_count.get(char, 0) + 1
            total += 1
    if total == 0:
        return f"{red}No letters to analyze{reset}", float('inf')
    frequencies = [(char, count, count / total * 100) for char, count in letter_count.items()]
    frequencies.sort(key=lambda x: x[1], reverse=True)
    out += f"{'Character':<10}{'Count':<10}{'Frequency %':<15}{'Bar Chart'}\n" + f"{grey}-{reset}" * 50 + "\n"
    for char, count, percentage in frequencies:
        out += f"{char:<10}{count:<10}{percentage:.2f}%{'':<10}{red}{'█' * (int(percentage) * 2)}{reset}\n"
    out += f"{grey}-{reset}" * 50 + "\n" + f"Total letters analyzed: {yellow}{total}{reset}\n"
    out += f"\n{yellow}Deviation from Standard English{reset}\n"
    out += f"{'Character':<10}{'Text %':<15}{'English %':<15}{'Deviation'}\n" + f"{grey}-{reset}" * 50 + "\n"
    text_freq = {char: percentage for char, _, percentage in frequencies}
    total_deviation = 0
    for char in sorted(REFERENCE_ENGLISH):
        text_percentage = text_freq.get(char, 0)
        deviation = text_percentage - REFERENCE_ENGLISH[char]
        total_deviation += abs(deviation)
        color = red if abs(deviation) > 3 else yellow if abs(deviation) > 1.5 else reset
        out += (f"{char:<10}{text_percentage:.2f}%{'':<10}{REFERENCE_ENGLISH[char]:.2f}%{'':<10}"
                f"{color}{deviation:+.2f}%{reset}\n")
    out += f"\n{yellow}Common Bigrams and Trigrams{reset}\n"
    tops = []
    for size in (2, 3):
        counts = {}
        for i in range(len(text) - size + 1):
            if all(text[i + k].isalpha() for k in range(size)):
                counts[text[i:i + size]] = counts.get(text[i:i + size], 0) + 1
        tops.append(sorted(counts.items(), key=lambda x: x[1], reverse=True)[:8])
    out += "Top Bigrams: " + ", ".join(f"{red}{gram}{reset}({n})" for gram, n in tops[0]) + "\n"
    out += "Top Trigrams: " + ", ".join(f"{red}{gram}{reset}({n})" for gram, n in tops[1]) + "\n"
    letters = "".join(char for char in text if char.isalpha())
    n = len(letters)
    ioc = 0.0 if n <= 1 else sum(c * (c - 1) for c in Counter(letters).values()) / (n * (n - 1))
    out += f"\n{yellow}Index of Coincidence: {red}{ioc:.6f}{reset}\n"
    out += f"Typical English text IoC: {yellow}0.0667{reset}\n"
    out += f"\n{grey}Analysis complete.{reset}"
    return out, total_deviation


def reference_strip(text):
    """Test-only reference: the colour-code strip loop of the old savers."""
    clean, skip = "", False
    for char in text:
        if char == '\033':
            skip = True
        elif skip and char == 'm':
            skip = False
        elif not skip:
            clean += char
    return clean


def reference_decimal(text):
    """Test-only reference: the decimal input of tools 74 and 75 before the separators."""
    return [int(x) for x in text.split() if x.strip()]


def reference_hex(text):
    """Test-only reference: the hex input of tools 74 and 75."""
    return [int(x, 16) for x in re.sub(r'[^0-9A-Fa-f]', ' ', text).split() if x.strip()]


def run_with_answers(run, answers):
    """Output of ``run()`` when input() returns ``answers`` in turn."""
    out = io.StringIO()
    with mock.patch("builtins.input", side_effect=list(answers)), contextlib.redirect_stdout(out):
        run()
    return out.getvalue()


# ------------------------------------------------------------------ frequency report

class FrequencyReportTests(unittest.TestCase):
    def test_report_and_score_are_unchanged(self):
        for text in random_texts(800, 1):
            self.assertEqual(utils.analyze_frequency(text), reference_analyze_frequency(text), repr(text))

    def test_likeness_is_the_reported_score(self):
        for text in random_texts(800, 2):
            self.assertEqual(utils.english_likeness(text), utils.analyze_frequency(text)[1], repr(text))
        self.assertEqual(utils.english_likeness("12 34 !"), float('inf'))

    def test_the_table_is_the_shared_english_table(self):
        self.assertEqual(dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ENGLISH_FREQUENCIES)), REFERENCE_ENGLISH)

    def test_ioc_counts_every_letter_after_upper_casing(self):
        self.assertEqual(utils.calculate_ioc("AaB1!"), 2 / 6)
        self.assertEqual(utils.calculate_ioc("ée"), 0.0)          # É and E are different letters here
        self.assertEqual(utils.calculate_ioc("x"), 0.0)


# ------------------------------------------------------------------ saving

class SaveTests(unittest.TestCase):
    def test_strip_ansi_matches_the_old_loop(self):
        for text in random_texts(200, 3):
            report = utils.analyze_frequency(text)[0]
            self.assertEqual(theme.strip_ansi(report), reference_strip(report))
        self.assertEqual(theme.strip_ansi("\033[38;5;203mred\033[0m \033[1mbold\033[0m"), "red bold")

    def test_save_to_file_writes_the_tool_format(self):
        report = utils.analyze_frequency(TEXT)[0]
        rows = [("LANTERN", "ASCII", "THE TEXT", 0.0661234, report, 12.3456), ("KEY", "ASCII", "x y", 0.07, "", float('inf'))]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "results.txt")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(utils.save_to_file(rows, path, "XOR Decryption Results"))
                self.assertFalse(utils.save_to_file(rows, folder, "XOR Decryption Results"))   # a folder: not written
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().split("\n")
        self.assertRegex(lines[0], r"^XOR Decryption Results - \d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        expected = ["=" * 80, "", "Match #1", "Key: LANTERN", "Result Type: ASCII", "Decrypted Text: THE TEXT",
                    "IoC: 0.066123", "English Likeness Score: 12.35 (lower is better)", ""]
        self.assertEqual(lines[1:10], expected)
        body = "\n".join(lines)
        self.assertIn(reference_strip(report) + "\n" + "=" * 80 + "\n\nMatch #2\n", body)
        self.assertIn("English Likeness Score: inf (lower is better)", body)
        self.assertTrue(body.endswith("Total matches found: 2\n"))
        self.assertNotIn("\033", body)


# ------------------------------------------------------------------ number input

class NumberInputTests(unittest.TestCase):
    def test_separators(self):
        cases = {
            "3 15 12": [3, 15, 12], "3.15.12": [3, 15, 12], "3-15-12": [3, 15, 12], "4. 7. 24. 11.": [4, 7, 24, 11],
            "1,2;3/4\u20145\u20136": [1, 2, 3, 4, 5, 6], "-3 -15": [-3, -15], "3,-15": [3, -15], "3--15": [3, -15],
            "-3-4": [-3, 4], "3 - 15": [3, 15], "+5 7": [5, 7], "5.": [5], "": [], " . , ": [],
        }
        for text, expected in cases.items():
            self.assertEqual(utils.parse_numbers(text), expected, text)

    def test_numbers_that_parsed_before_parse_the_same(self):
        rng = random.Random(4)
        spaces = [" ", "  ", "\t", "\n", "\u00a0", "\u3000"]
        for _ in range(1500):
            parts = []
            for _ in range(rng.randint(0, 20)):
                number = str(rng.randint(0, 10 ** rng.randint(1, 6)))
                if rng.random() < 0.1 and len(number) > 1:
                    number = number[0] + "_" + number[1:]
                parts.append(rng.choice(["", "", "-", "+"]) + number + rng.choice(spaces))
            text = rng.choice(["", " "]) + "".join(parts)
            self.assertEqual(utils.parse_numbers(text), reference_decimal(text), repr(text))

    def test_hex_is_unchanged(self):
        rng = random.Random(5)
        for _ in range(1000):
            text = "".join(rng.choice("0123456789abcdefABCDEF  ,.-:xg") for _ in range(rng.randint(0, 60)))
            self.assertEqual(utils.parse_numbers(text, 16), reference_hex(text), text)

    def test_text_that_is_not_a_number_is_refused(self):
        for text in ("3a", "1.2b", "x"):
            with self.assertRaises(ValueError):
                utils.parse_numbers(text)

    def test_the_tools_read_numbers_with_separators(self):
        import modular_add_sub as mod
        import xor
        self.assertEqual(mod.parse_input("3.15.12", "decimal"), [3, 15, 12])
        self.assertEqual(xor.parse_input("72,105", "decimal"), [72, 105])
        self.assertEqual(mod.parse_input("ff-10", "hex"), [255, 16])
        # A..Z written as 2..27: subtracting the key C (2) gives the letters back.
        values = mod.parse_input("2.3.4 27", "decimal")
        self.assertEqual(mod.map_to_alphabet(mod.modular_operation(values, "C", "subtract")), "ABCZ")


# ------------------------------------------------------------------ tool 74 string input

class ModularStringInputTests(unittest.TestCase):
    def test_ascii_text_is_read_as_before(self):
        import modular_add_sub as mod
        rng = random.Random(6)
        for _ in range(1000):
            text = "".join(chr(rng.randint(32, 126)) for _ in range(rng.randint(0, 120)))
            expected = [ord(c.upper()) - ord('A') if c.isalpha() else -1 for c in text]
            self.assertEqual(mod.parse_input(text), expected, text)

    def test_letters_outside_a_to_z_are_gaps(self):
        import modular_add_sub as mod
        # é and Ω gave out-of-range values and ß raised TypeError before; ı and ſ upper-case to I and S.
        self.assertEqual(mod.parse_input("éßΩﬁıſ"), [-1, -1, -1, -1, 8, 18])
        self.assertEqual(mod.map_to_alphabet(mod.modular_operation(mod.parse_input("Café!"), "B", "add")), "DBG  ")


# ------------------------------------------------------------------ tools 74 and 75 word lists

class WordListAttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "scripts", "data", "words_alpha.txt"), encoding="utf-8") as handle:
            words = handle.read().splitlines()[:3000] + ["lantern", "café", ""]
        handle = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
        handle.write("\n".join(words))
        handle.close()
        cls.path = handle.name

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.path)

    def attack(self, module, *args):
        old_path, module.WORDLIST_PATH = module.WORDLIST_PATH, self.path
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                return module.brute_force_with_ioc(*args), out.getvalue()
        finally:
            module.WORDLIST_PATH = old_path

    def check_frequency_filter(self, module, args, threshold):
        """With frequency analysis, the window rows kept are exactly those whose
        English likeness is at most the threshold, each with its report."""
        plain, _ = self.attack(module, *args, False, threshold)
        filtered, _ = self.attack(module, *args, True, threshold)
        window = [row for row in plain if row[2].strip()]          # (0, 1) window: every non-blank row
        self.assertEqual({row[0] for row in filtered if row[4]},
                         {row[0] for row in window if utils.english_likeness(row[2]) <= threshold})
        for row in filtered:
            if row[4]:
                self.assertEqual((row[4], row[5]), utils.analyze_frequency(row[2]))
        self.assertEqual([row[5] for row in filtered], sorted(row[5] for row in filtered))

    def test_xor_frequency_filter(self):
        import xor
        cipher = xor.xor_values(xor.parse_input(TEXT), "LANTERN")
        self.check_frequency_filter(xor, (cipher, 0.0, 1.0), 60.0)

    def test_modular_frequency_filter(self):
        import modular_add_sub as mod
        cipher = mod.modular_operation(mod.parse_input(TEXT), "LANTERN", "add")
        self.check_frequency_filter(mod, (cipher, "subtract", 26, 0, None, 0.0, 1.0), 60.0)

    def test_planted_keys_rank_first_and_messages_name_english(self):
        import modular_add_sub as mod
        import xor
        with mock.patch.dict(os.environ, {"CCT_LANGUAGE": "english"}):
            rows, out = self.attack(xor, xor.xor_values(xor.parse_input(TEXT), "LANTERN"))
            self.assertEqual(rows[0][0], "LANTERN")
            self.assertIn("most English-like results outside it", out)
            rows, out = self.attack(mod, mod.modular_operation(mod.parse_input(TEXT), "LANTERN", "add"),
                                    "subtract", 26, 0)
            self.assertEqual(rows[0][0], "LANTERN")
            self.assertIn("most English-like results outside it", out)


# ------------------------------------------------------------------ tool 81

class TextFormatterTests(unittest.TestCase):
    def test_reverse_each_word(self):
        """Option 10: each word backwards, punctuation and elided prefixes in place."""
        import text_formatter as tf
        text = "22r4d1 l25q d'2rt2 l'2rt51. J'sdn2tt1 r54t2r! T’m31 (s5lp)"
        reversed_words = tf.reverse_each_word(text)
        self.assertEqual(reversed_words, "1d4r22 q52l d'2tr2 l'15tr2. J'1tt2nds r2t45r! T’13m (pl5s)")
        self.assertEqual(tf.reverse_each_word(reversed_words), text)
        self.assertEqual(tf.reverse_each_word("ABC DEF"), "CBA FED")

    def test_options_1_to_4_are_unchanged(self):
        import text_formatter as tf

        def blocks(text):           # the old option 3
            clean = "".join(filter(str.isalpha, text)).upper()
            return " ".join(clean[i:i + 5] for i in range(0, len(clean), 5))

        expected = {
            "1": lambda t: "".join(filter(str.isalpha, t)).upper(),
            "2": lambda t: t.replace(" ", ""),
            "3": blocks,
            "4": lambda t: t[::-1],
        }
        for text in [t for t in random_texts(40, 7) if t]:
            for choice, result in expected.items():
                out = run_with_answers(tf.run, [text, choice])
                self.assertTrue(out.endswith(f"\n{theme.GREEN}Result:{theme.RESET}\n{result(text)}\n"), (text, choice))

    def test_keep_letters_and_digits(self):
        import text_formatter as tf
        self.assertEqual(tf.keep_letters_and_digits(FIGARO), "N1RC175T6E4P87F5C87BE68B6CT6CJ2006RC")

    def test_fold_accents(self):
        import text_formatter as tf
        self.assertEqual(tf.fold_accents("Œuvre déjà Ça, Æsir ﬁn x² straße"), "OEuvre deja Ca, AEsir fin x2 straße")
        self.assertEqual(tf.fold_accents(TEXT), TEXT)

    def test_symbol_counts(self):
        import text_formatter as tf
        tokens, counts = tf.symbol_counts(FIGARO)
        self.assertEqual(tokens.digit_mode, "chars")
        self.assertEqual(sum(count for _, count in counts), len(tokens))
        self.assertEqual(counts[:2], [("C", 5), ("6", 5)])        # a tie: letters before digits
        tokens, counts = tf.symbol_counts("4. 7. 24. 11. 4.")
        self.assertEqual(counts, [("4", 2), ("7", 1), ("11", 1), ("24", 1)])

    def test_numbers_to_letters(self):
        import text_formatter as tf
        self.assertEqual(tf.numbers_to_letters("4. 7. 24. 11."), ("D. G. X. K.", 4, 0))
        self.assertEqual(tf.numbers_to_letters("2 27 28 1", 1), ("A Z 28 1", 2, 2))
        self.assertEqual(tf.numbers_to_letters("0 25", -1), ("A Z", 2, 0))
        self.assertEqual(tf.numbers_to_letters("0512 26 7", pairs=True), ("EL Z G", 4, 0))
        self.assertEqual(tf.numbers_to_letters("abc"), ("abc", 0, 0))

    def test_letters_to_numbers(self):
        import text_formatter as tf
        self.assertEqual(tf.letters_to_numbers("HELLO WORLD"), "8 5 12 12 15 23 15 18 12 4")
        self.assertEqual(tf.letters_to_numbers("Hello, world", separator="."), "8.5.12.12.15, 23.15.18.12.4")
        self.assertEqual(tf.letters_to_numbers("AZ", 2), "3 28")
        self.assertEqual(tf.letters_to_numbers("A1 12B é"), "1 1 12 2 é")

    def test_round_trip(self):
        import text_formatter as tf
        rng = random.Random(8)
        for _ in range(200):
            words = " ".join("".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(rng.randint(1, 9)))
                             for _ in range(rng.randint(1, 6)))
            offset = rng.randint(-1, 5)
            numbers = tf.letters_to_numbers(words, offset, ".")
            letters, converted, kept = tf.numbers_to_letters(numbers, offset)
            self.assertEqual(letters.replace(".", ""), words)
            self.assertEqual((converted, kept), (len(words.replace(" ", "")), 0))

    def test_new_options_in_the_menu(self):
        import text_formatter as tf
        self.assertIn("D. G. X. K.\n", run_with_answers(tf.run, ["4. 7. 24. 11.", "8", "", ""]))
        self.assertIn("2 3\n", run_with_answers(tf.run, ["ab", "9", "1", ""]))
        self.assertIn("Symbol", run_with_answers(tf.run, [FIGARO, "7", ""]))
        self.assertIn("Invalid selection", run_with_answers(tf.run, ["abc", "x"]))
        self.assertIn("whole number", run_with_answers(tf.run, ["abc", "8", "one"]))


# ------------------------------------------------------------------ batch input files

class InputFileTests(unittest.TestCase):
    def read(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "inputs.txt")
            with open(path, "wb") as handle:
                handle.write(data)
            out = io.StringIO()
            with mock.patch("builtins.input", side_effect=["2", path]), contextlib.redirect_stdout(out):
                return utils.get_input_ciphertexts(), out.getvalue()

    def test_utf8_lines_and_byte_order_mark(self):
        texts, _ = self.read("\ufeffABC DEF\r\n\r\n  ÉCOLE  \nxyz".encode("utf-8"))
        self.assertEqual(texts, ["ABC DEF", "ÉCOLE", "xyz"])

    def test_windows_1252_file_is_read(self):
        texts, out = self.read("CAFÉ\nŒUVRE\n".encode("cp1252"))
        self.assertEqual(texts, ["CAFÉ", "ŒUVRE"])
        self.assertIn("Windows-1252", out)

    def test_utf16_file_is_read(self):
        texts, out = self.read("ABC\r\nÉCOLE\r\n".encode("utf-16"))     # with its byte-order mark
        self.assertEqual(texts, ["ABC", "ÉCOLE"])
        self.assertNotIn("Windows-1252", out)

    def test_unreadable_file_is_reported(self):
        texts, out = self.read(b"\x81\x8d\n")          # neither UTF-8 nor Windows-1252
        self.assertEqual(texts, [])
        self.assertIn("Error reading file", out)

    def test_manual_entry(self):
        with mock.patch("builtins.input", side_effect=["1", "  XYZ  "]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(utils.get_input_ciphertexts(), ["XYZ"])


if __name__ == "__main__":
    unittest.main()
