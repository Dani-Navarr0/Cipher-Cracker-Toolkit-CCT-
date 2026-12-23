"""Tests for tool 57 (Morbit, Pollux, Fractionated Morse) and its C engine
(native/morse.c) against a small Python reference.
Run: python -m unittest tests.test_morse_ciphers"""
import builtins
import contextlib
import ctypes
import io
import math
import os
import random
import re
import sys
import unittest
from itertools import permutations, product
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import compute  # noqa: E402
import morse_ciphers as mc  # noqa: E402
import native  # noqa: E402
import session  # noqa: E402
from native import morse  # noqa: E402
from ngram_scoring import default_ngram_path, load_ngram_scores  # noqa: E402

NATIVE = native.available()
LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CODES = (".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- "
         "-.-- --..").split()
PLAIN = ("THE OLD FERRYMAN SAID THAT THE WATER HAD BEEN RISING FOR THREE DAYS AND THAT NOBODY IN THE SMALL TOWN BY "
         "THE RIVER KNEW WHAT WOULD HAPPEN WHEN THE BRIDGE WAS GONE AND THE ROAD WAS CLOSED")
# The worked examples of the ACA: (cipher, key, plaintext, ciphertext)
PUBLISHED = (("fractionated", "ROUNDTABLE", "COME AT ONCE", "CBIILTMHVVFL"),
             ("morbit", "WISECRACK", "ONCE UPON A TIME", "27435881512827465679378"),
             ("pollux", "x-..x.--x.", "LUCK HELPS", "086393425702417685963041456234908745360"))


# ---- test-only reference

def ref_stream(text):
    return "xx".join("x".join(CODES[LETTERS.index(c)] for c in word) for word in text.split())


def ref_write(text, unit, key, rng):
    """Ciphertext codes: key[symbol] = unit number."""
    stream = ref_stream(text)
    stream += "x" * (-len(stream) % unit)
    names = ["".join(p) for p in product(".-x", repeat=unit)]
    return bytes(rng.choice([s for s, k in enumerate(key) if names[k] == stream[i:i + unit]])
                 for i in range(0, len(stream), unit))


def ref_decode(codes, unit, key):
    """(letter codes, bad groups): symbol by symbol, no tables."""
    names = ["".join(p) for p in product(".-x", repeat=unit)]
    letters, bad, group, xs = [], 0, "", 2
    for sign in "".join(names[key[c]] for c in codes) + "|":
        if sign in ".-":
            group, xs = group + sign, 0
            continue
        if group:
            if group in CODES:
                letters.append(CODES.index(group))
            else:
                bad += 1
            group, xs = "", 1
        elif sign == "x":
            bad += xs == 2
            xs = 2
    return bytes(letters), bad


def ref_fitness(letters, bad, model, penalty, weight=0.5):
    windows = len(letters) - model.size + 1
    if windows < 1:
        return -9999.0
    total = 0
    for at in range(windows):
        index = 0
        for code in letters[at:at + model.size]:
            index = index * 26 + code
        total += model.scores[index]
    shares = [letters.count(c) / len(letters) for c in set(letters)]
    entropy = -sum(p * math.log2(p) for p in shares)
    return total / windows * entropy ** weight * (len(letters) / (len(letters) + bad)) ** penalty


def run_scripted(answers):
    """mc.run() with ``answers`` typed at its prompts, in one process; returns
    (what it printed without colours, the prompts)."""
    feed, prompts = iter(answers), []

    def fake_input(prompt=""):
        prompts.append(prompt)
        return next(feed)
    with mock.patch.object(builtins, "input", fake_input), mock.patch.object(compute, "workers", lambda jobs=None: 1), \
            contextlib.redirect_stdout(io.StringIO()) as printed:
        mc.run()
    return re.sub(r"\033\[[0-9;?]*[A-Za-z]", "", printed.getvalue()), prompts


class KnownKeyTests(unittest.TestCase):
    def test_published_examples(self):
        for kind, key, plain, cipher in PUBLISHED:
            with self.subTest(kind=kind):
                key = mc.read_key(kind, key)
                self.assertEqual(mc.decrypt(kind, cipher, key), plain)
                if kind == "pollux":      # the digits of a sign are free: compare the signs
                    written = mc.encrypt(kind, plain, key, random.Random(1))
                    signs = dict(zip("1234567890", "x-..x.--x."))
                    self.assertEqual([signs[c] for c in written], [signs[c] for c in cipher])
                else:
                    self.assertEqual(mc.encrypt(kind, plain, key), cipher)

    def test_keys(self):
        self.assertEqual(mc.key_text("morbit", mc.read_key("morbit", "WISECRACK")), "958427136")    # ACA
        self.assertEqual(mc.read_key("morbit", "958427136"), mc.read_key("morbit", "wisecrack"))
        self.assertEqual(mc.key_text("fractionated", mc.read_key("fractionated", "round table")),
                         "ROUNDTABLECFGHIJKMPQSVWXYZ")
        self.assertEqual(mc.key_text("pollux", mc.read_key("pollux", "X-..x.--x."), used="123"), "x-.???????")
        for kind, bad in (("morbit", "SHORT"), ("morbit", "112345678"), ("pollux", "x-..x.--x"), ("pollux", "." * 10),
                          ("pollux", "x-..x.--xo"), ("fractionated", ""), ("fractionated", "KEY1")):
            self.assertRaises(ValueError, mc.read_key, kind, bad)

    def test_every_length_and_padding(self):
        rng = random.Random(2)
        for n in range(1, 40):
            text = " ".join("".join(rng.choices(LETTERS + "0123456789", k=rng.randint(1, 6))) for _ in range(n % 5 + 1))
            for kind, key, _, _ in PUBLISHED:
                key = mc.read_key(kind, key)
                self.assertEqual(mc.decrypt(kind, mc.encrypt(kind, text, key, rng), key), text)
        self.assertEqual(mc.from_stream(".-..-.-x-.xxx-"), "?N ?T")          # no letter; an x too many
        self.assertRaises(ValueError, mc.to_stream, "caf\u00e9")
        self.assertRaises(ValueError, mc.to_stream, " ... ")

    def test_detect(self):
        self.assertEqual(mc.detect("CBIIL TMHVV FL"), ["fractionated"])
        self.assertEqual(mc.detect("08639 34257"), ["pollux"])
        self.assertEqual(mc.detect("27435 88151"), ["morbit", "pollux"])
        self.assertRaises(ValueError, mc.detect, "ABC 123")


@unittest.skipUnless(NATIVE, "native library not built")
class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = load_ngram_scores(default_ngram_path())

    def test_score_matches_the_reference(self):
        rng = random.Random(3)
        for nsym, unit in ((9, 2), (10, 1), (26, 3)):
            for trial in range(40):
                key = bytes(rng.choices(range(3), k=10) if unit == 1 else rng.sample(range(nsym), nsym))
                n = rng.randint(1, 80)
                codes = bytes(rng.randrange(nsym) for _ in range(n))
                if trial % 4 == 0 and len(set(key)) > 2:
                    codes = ref_write(PLAIN[:40].strip(), unit, key, rng)
                fitness, letters = morse.score(morse.make_cipher(codes, nsym, self.model, 3.0), key)
                expected, bad = ref_decode(codes, unit, key)
                self.assertEqual(letters, expected)
                self.assertAlmostEqual(fitness, ref_fitness(expected, bad, self.model, 3.0), places=9)

    def test_search_matches_every_key_in_python(self):
        """Few cipher symbols, so that Python can try every key: the fitnesses
        of the best keys, and how many decode within the limit."""
        rng = random.Random(4)
        for nsym, unit, used in ((9, 2, (0, 3, 4, 7)), (10, 1, (1, 2, 5, 6, 9))):
            codes = bytes(rng.choice(used) for _ in range(30))
            keys = permutations(range(9), len(used)) if unit == 2 else product(range(3), repeat=len(used))
            scored = []
            for values in keys:
                letters, bad = ref_decode(codes, unit, dict(zip(used, values)))
                fitness = ref_fitness(letters, bad, self.model, 2.0)
                # the end of the text is not part of the limit
                if fitness > -9999.0 and self.bad_before_the_end(codes, unit, dict(zip(used, values))) <= 3:
                    scored.append(fitness)
            found, valid, tried = morse.search(morse.make_cipher(codes, nsym, self.model, 2.0), 3, keep=20)
            self.assertEqual((valid, tried), (len(scored), morse.KEYS[nsym]))
            for (fitness, key), expected in zip(found, sorted(scored, reverse=True), strict=False):
                self.assertAlmostEqual(fitness, expected, places=9)
                self.assertEqual(fitness, morse.score(morse.make_cipher(codes, nsym, self.model, 2.0), key)[0])

    @staticmethod
    def bad_before_the_end(codes, unit, key):
        """ref_decode's bad groups without a group that the text ends in."""
        names = ["".join(p) for p in product(".-x", repeat=unit)]
        stream = "".join(names[key[c]] for c in codes)
        bad = ref_decode(codes, unit, key)[1]
        return bad - (stream[-1] != "x" and stream.split("x")[-1] not in CODES)

    def test_search_does_not_depend_on_the_call_size(self):
        codes = ref_write(PLAIN[:60], 2, random.Random(5).sample(range(9), 9), random.Random(5))
        cipher = morse.make_cipher(codes, 9, self.model, mc.PENALTY)
        whole = morse.search(cipher, 6)
        with mock.patch.object(morse, "WORK", 777 * cipher.n):
            self.assertEqual(morse.search(cipher, 6), whole)

    def test_anneal_is_repeatable_and_ends_on_a_peak(self):
        rng = random.Random(6)
        key = rng.sample(range(26), 26)
        cipher = morse.make_cipher(ref_write(PLAIN, 3, key, rng), 26, self.model, mc.PENALTY)
        start = rng.sample(range(26), 26)
        # 300 steps end far from a peak, so the polish has to reach it
        fitness, found = morse.anneal(cipher, start, 300, 5.0, 1.0, seed=7)
        self.assertEqual((fitness, found), morse.anneal(cipher, start, 300, 5.0, 1.0, seed=7))
        self.assertEqual(sorted(found), list(range(26)))
        self.assertEqual(fitness, morse.score(cipher, found)[0])
        for a in range(26):
            for b in range(a):
                other = bytearray(found)
                other[a], other[b] = other[b], other[a]
                self.assertLessEqual(morse.score(cipher, other)[0], fitness + 1e-9)

    def test_invalid_input(self):
        for codes, nsym in ((b"", 9), (b"\x09", 9), (b"\x00", 12)):
            self.assertRaises(ValueError, morse.make_cipher, codes, nsym, self.model, 1.0)
        cipher = morse.make_cipher(b"\x00\x01\x02", 9, self.model, 1.0)
        self.assertRaises(ValueError, morse.score, cipher, b"\x00")
        self.assertRaises(ValueError, morse.anneal, cipher, b"\x00", 10, 5.0)
        self.assertEqual(morse.score(cipher, bytes([99] * 9)), (-9999.0, b""))
        self.assertRaises(ValueError, morse.anneal, cipher, bytes([99] * 9), 10, 5.0)
        cipher.nsym = 27                                    # refused by the C side itself
        out, count = ctypes.create_string_buffer(64), ctypes.c_int32()
        self.assertEqual(native.library().cct_morse_score(ctypes.byref(cipher), bytes(27), out, ctypes.byref(count)),
                         -9999.0)

    def test_ctrl_c_keeps_the_best_key_so_far(self):
        cipher = morse.make_cipher(ref_write(PLAIN, 2, list(range(9)), random.Random(8)), 9, self.model, mc.PENALTY)

        def stop(done, best):
            raise KeyboardInterrupt
        with contextlib.redirect_stdout(io.StringIO()):
            found, _, tried = morse.search(cipher, 12, report=stop)
            self.assertLess(tried, morse.KEYS[9])
            self.assertEqual(found[0][1], bytes(range(9)))         # the first key of all
            triples = morse.make_cipher(ref_write(PLAIN, 3, list(range(26)), random.Random(8)), 26, self.model, 8.0)
            fitness, key = morse.anneal(triples, range(26), 10 ** 9, 5.0, 1.0, seed=9, report=stop)
        self.assertEqual(sorted(key), list(range(26)))
        self.assertGreaterEqual(fitness, morse.score(triples, range(26))[0])


@unittest.skipUnless(NATIVE, "native library not built")
class SolveTests(unittest.TestCase):
    def test_planted_morbit_and_pollux(self):
        rng = random.Random(10)
        for kind in ("morbit", "pollux"):
            symbols = mc.KINDS[kind].symbols
            for text in (PLAIN[:48], PLAIN, "THE TRAIN LEAVES AT 1845 FROM PLATFORM 9 AND THE OLD MAN WILL BE ON IT"):
                key = bytes(rng.sample(range(9), 9)) if kind == "morbit" else bytes(rng.sample([0, 1, 2] * 4, 10))
                cipher = mc.encrypt(kind, text, key, rng)
                fitness, found, plain = mc.solve(kind, cipher)[0]
                self.assertEqual(plain, text)
                self.assertEqual(mc.key_text(kind, found, cipher), mc.key_text(kind, key, cipher))
                self.assertLessEqual(set(cipher), set(symbols))

    def test_a_copying_error_does_not_hide_the_key(self):
        cipher = list(mc.encrypt("morbit", PLAIN, mc.read_key("morbit", "WISECRACK")))
        for at in (40, 90, 150):
            cipher[at] = "9" if cipher[at] != "9" else "1"
        self.assertEqual(mc.solve("morbit", "".join(cipher))[0][1], mc.read_key("morbit", "WISECRACK"))

    def test_planted_fractionated_morse(self):
        key = mc.read_key("fractionated", "ROUNDTABLE")
        with mock.patch.object(compute, "workers", lambda jobs=None: 1):
            cipher = mc.encrypt("fractionated", PLAIN, key)
            results = mc.solve("fractionated", cipher, runs=2, steps=500_000, seed=1)
            self.assertEqual(mc.solve("fractionated", cipher, 2, 300, 1), mc.solve("fractionated", cipher, 2, 300, 1))
        self.assertEqual(results[0][2], PLAIN)

    def test_menu(self):
        cipher = mc.encrypt("morbit", PLAIN[:60], mc.read_key("morbit", "WISECRACK"))
        printed, prompts = run_scripted(["", cipher, ""])
        self.assertTrue(session.asks_for_ciphertext(prompts[1]))
        self.assertIn("Enter = Morbit or Pollux", prompts[2])
        self.assertLess(printed.index("Morbit: key 958427136"), printed.index("Pollux: key"))
        self.assertIn("[reads as English] (best of every key)\n" + PLAIN[:60].strip(), printed)
        self.assertNotIn("Morbit: key", run_scripted(["1", cipher, "2"])[0])           # overridden
        cipher = mc.encrypt("fractionated", PLAIN, mc.read_key("fractionated", "ROUNDTABLE"))
        printed, _ = run_scripted(["1", cipher, "", "300,000", "2"])
        self.assertRegex(printed, r"Fractionated Morse: key .{26} fitness .* \([12]/2 runs agree\)")


class MenuTests(unittest.TestCase):
    def test_what_the_solver_shows(self):
        """The answers reach solve(); the agreement; and an interrupted search says so."""
        calls, tried = [], [3, 3]

        def solve(kind, symbols, runs, steps, report):
            calls.append((kind, runs, steps))
            report(*tried, 200.0)
            return [(200.0 - i, bytes(range(26)), text) for i, text in enumerate((PLAIN, PLAIN, "X"))]
        with mock.patch.object(mc, "solve", solve), mock.patch.object(native, "require"):
            printed, _ = run_scripted(["", "ABCDE" * 9, "", "5,000", "3"])
            self.assertEqual(calls, [("fractionated", 3, 5000)])
            self.assertIn("(2/3 runs agree)", printed)
            self.assertIn("(best of every key)", run_scripted(["", "12345" * 9, "1"])[0])
            calls.clear()
            tried[:] = 1000, 362_880
            self.assertIn("(best of the first 1,000 of 362,880 keys)", run_scripted(["", "12345" * 9, ""])[0])
            self.assertEqual([kind for kind, _, _ in calls], ["morbit"])          # Pollux is not started

    def test_known_key(self):
        for (kind, key, plain, cipher), number in zip(PUBLISHED, "312"):
            with self.subTest(kind=kind):
                printed, prompts = run_scripted(["2", cipher, "", key])
                self.assertIn("\n" + plain, printed)
                self.assertTrue(session.asks_for_ciphertext(prompts[1]))
                self.assertIn(plain, run_scripted(["2", cipher, number, ""])[0])        # Enter = the example's key
                printed, prompts = run_scripted(["3", plain, number, ""])
                self.assertFalse(session.asks_for_ciphertext(prompts[1]))
                if kind != "pollux":
                    self.assertIn(" ".join(re.findall(".{1,5}", cipher)), printed)

    def test_bad_input(self):
        for answers, message in ((["", "ABC 123"], "mixes letters and digits"), (["", "", ""], "the text is empty"),
                                 (["", "1234567", ""], "at least 20"), (["", "1230" * 9, "1"], "Morbit is written in"),
                                 (["2", "12345", "3", "KEY"], "Fractionated Morse is written in the letters"),
                                 (["2", "12345", "1", "SHORT"], "a word of 9 letters"),
                                 (["3", "caf\u00e9", "1", ""], "no Morse code"), (["3", "", "1", ""], "no letters")):
            with self.subTest(answers=answers):
                self.assertIn(message, run_scripted(answers)[0])


if __name__ == "__main__":
    unittest.main()
