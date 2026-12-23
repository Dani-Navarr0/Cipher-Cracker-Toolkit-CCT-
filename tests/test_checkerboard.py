"""Tests for tool 56 (Straddling Checkerboard / Monome-Dinome).
Run: python -m unittest tests.test_checkerboard"""
import builtins
import contextlib
import io
import math
import os
import random
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import checkerboard as cb  # noqa: E402
import cipher_profile as cp  # noqa: E402
import compute  # noqa: E402
import native  # noqa: E402
import session  # noqa: E402
from ngram_scoring import default_ngram_path, load_ngram_scores, text_to_codes  # noqa: E402

NATIVE = native.available()
LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
PLAIN = ("THE OLD FERRYMAN SAID THAT THE WATER HAD BEEN RISING FOR THREE DAYS AND THAT NOBODY IN THE SMALL TOWN BY "
         "THE RIVER KNEW WHAT WOULD HAPPEN WHEN THE BRIDGE WAS GONE AND THE ROAD WAS CLOSED").replace(" ", "")
# Wikipedia, Straddling checkerboard: board with blanks at 2 and 6
WIKIPEDIA = ("ATTACKATDAWN", "3113212731223655")
# ACA, Monome-Dinome: columns 18927054, row digits 6 and 3
ACA = ("HIGHFREQUENCYKEYSSHORTENCIPHERTEXT", "6006760627539325168346553444608795168038605795359")


def random_board(rng, monome=False):
    """(symbol -> digits, row digits), built without the tool's code."""
    digits = rng.sample("0123456789", 10)
    columns, rows = digits[:8], digits[8:]
    if monome:
        letters = rng.sample([c for c in LETTERS if c not in "JZ"], 24)
        board = {c: ("", *rows)[i // 8] + columns[i % 8] for i, c in enumerate(letters)}
        board["J"], board["Z"] = board["I"], board["Y"]
    else:
        symbols = rng.sample(LETTERS + "./", 28)
        board = {c: columns[i] for i, c in enumerate(symbols[:8])}
        board.update({c: rows[i // 10] + str(i % 10) for i, c in enumerate(symbols[8:])})
    return board, "".join(sorted(rows))


def write(text, board):
    return "".join(board[ch] for ch in text)


def run_scripted(answers):
    """cb.run() with ``answers`` typed at its prompts, in one process; returns
    (what it printed without colours, the prompts)."""
    feed, prompts = iter(answers), []

    def fake_input(prompt=""):
        prompts.append(prompt)
        return next(feed)
    with mock.patch.object(builtins, "input", fake_input), mock.patch.object(compute, "workers", lambda jobs=None: 1), \
            contextlib.redirect_stdout(io.StringIO()) as printed:
        cb.run()
    return re.sub(r"\033\[[0-9;?]*[A-Za-z]", "", printed.getvalue()), prompts


class KnownBoardTests(unittest.TestCase):
    def test_published_examples(self):
        straddling = cb.straddling_board("ET_AON_RIS BCDFGHJKLM PQ/UVWXYZ.")
        monome = cb.monome_board("NOTARIES BCDFGHKL MPQUVWXY", "18927054", "63")
        for board, (plain, digits) in ((straddling, WIKIPEDIA), (monome, ACA)):
            self.assertEqual(cb.encrypt(plain, board), digits)
            self.assertEqual(cb.decrypt(digits, board), plain)
        self.assertEqual(cb.decrypt("31132 12731 22365 5", straddling), "ATTACKATDAWN")
        self.assertEqual(cb.decrypt(cb.encrypt("jazz", monome), monome), "IAYY")     # shared cells

    def test_boards_match_an_independent_construction(self):
        rng = random.Random(1)
        for _ in range(30):
            board, rows = random_board(rng)
            columns = "".join(rng.sample("0123456789", 10))
            symbol_of = {code: symbol for symbol, code in board.items()}
            order = [d for d in columns if d in rows]
            typed = " ".join("".join(symbol_of.get(row + c, "_") for c in columns) for row in ["", *order])
            self.assertEqual(cb.straddling_board(typed, columns), board)
            text = "".join(rng.choices(LETTERS + "./", k=50))
            self.assertEqual(cb.encrypt(text, board), write(text, board))
            self.assertEqual(cb.decrypt(write(text, board), board), text)

    def test_digits_outside_the_board(self):
        monome = cb.monome_board(*cb.MONOME_EXAMPLE)
        self.assertEqual(cb.decrypt("163" + "6", monome), "N??")       # 63: a row digit as column; 6: cut off

    def test_bad_boards_and_texts(self):
        good = cb.straddling_board(cb.STRADDLING_EXAMPLE)
        for call in (lambda: cb.straddling_board("ABC"), lambda: cb.straddling_board("ETXAONYRIS " + "_" * 20),
                     lambda: cb.straddling_board("ET_AON_RIS BCDFGHJKLM PQ/UVWXYZE"),
                     lambda: cb.straddling_board(cb.STRADDLING_EXAMPLE, "0123456788"),
                     lambda: cb.monome_board("ABC", "18927054", "63"),
                     lambda: cb.monome_board("NOTARIES BCDFGHKL MPQUVWXY", "18927054", "61"),
                     lambda: cb.encrypt("ROOM 7", good), lambda: cb.decrypt("31A", good)):
            self.assertRaises(ValueError, call)


class ReadingTests(unittest.TestCase):
    def test_possible_pairs(self):
        self.assertEqual(cb.split("3113212731223655", "26"), "3 1 1 3 21 27 3 1 22 3 65 5".split())
        pairs = dict(cb.readings("1234567890"))
        self.assertEqual(pairs["12"], "12 3 4 5 6 7 8 9 0".split())
        self.assertEqual(pairs["29"], "1 23 4 5 6 7 8 90".split())
        self.assertNotIn("03", pairs)                                       # ends on the row digit 0
        self.assertIn("12", dict(cb.readings("3123145")))
        self.assertNotIn("12", dict(cb.readings("3123145", monome_only=True)))      # 12: row digit 2 as column
        self.assertEqual((cb.readings(""), cb.readings("1" * 70)), ([], []))

    def test_the_true_pair_is_ranked_high(self):
        rng = random.Random(2)
        for monome in (False, True):
            for _ in range(20):
                board, rows = random_board(rng, monome)
                found = [pair for pair, _ in cb.readings(write(PLAIN, board), monome)]
                self.assertIn(rows, found[:10])
                if monome:
                    self.assertEqual(found[0], rows)


@unittest.skipUnless(NATIVE, "native library not built")
class SolveTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(compute, "workers", lambda jobs=None: 1)
        patch.start()
        self.addCleanup(patch.stop)

    def test_planted_texts(self):
        rng = random.Random(3)
        for monome in (False, True):
            board, rows = random_board(rng, monome)
            expected = PLAIN.replace("J", "I").replace("Z", "Y") if monome else PLAIN
            results = cb.solve(write(PLAIN, board), monome, runs=1, seed=4)
            fitness, pair, plain, letters = results[0]
            self.assertEqual((pair, plain), (rows, expected))
            self.assertEqual(cb.is_monome(cb.split(write(PLAIN, board), pair), pair), monome)
            self.assertAlmostEqual(fitness, cp.fitness_function()(text_to_codes(plain)), places=9)
            self.assertTrue(cp.judge(fitness, cp.references(len(plain))).startswith("reads"))
            for letter in set(PLAIN):
                self.assertEqual(letters[board[letter]], letter)

    def test_more_than_26_symbols(self):
        """All 28 cells used: the two rarest stay open, the rest is solved."""
        text = PLAIN + "QUIZXJ./" + PLAIN
        board, rows = random_board(random.Random(5))
        fitness, pair, plain, letters = cb.solve(write(text, board), pairs=4, runs=1, seed=6)[0]
        self.assertEqual((pair, len(letters), len(plain)), (rows, 26, len(text)))
        self.assertEqual(plain.count("?"), 2)
        self.assertEqual(plain[:len(PLAIN)], PLAIN)
        # no n-gram is scored across a '?'
        model, pieces = load_ngram_scores(default_ngram_path()), [text_to_codes(piece) for piece in plain.split("?")]
        grams = [model.scores[sum(code * 26 ** k for k, code in enumerate(reversed(piece[i:i + model.size])))]
                 for piece in pieces for i in range(len(piece) - model.size + 1)]
        shares = [plain.count(letter) / (len(plain) - 2) for letter in set(plain) - {"?"}]
        entropy = -sum(p * math.log2(p) for p in shares)
        self.assertAlmostEqual(fitness, sum(grams) / len(grams) * entropy ** 0.5, places=9)

    def test_processes_give_the_same_results(self):
        board, rows = random_board(random.Random(7))
        digits = write(PLAIN, board)
        alone = cb.solve(digits, pairs=2, runs=2, steps=20_000, seed=8)
        with mock.patch.object(compute, "workers", lambda jobs=None: 2):
            self.assertEqual(cb.solve(digits, pairs=2, runs=2, steps=20_000, seed=8), alone)

    def test_menu(self):
        board, rows = random_board(random.Random(9))
        printed, prompts = run_scripted(["", write(PLAIN, board), "", "3", "2"])
        self.assertIn(PLAIN, printed)
        self.assertIn(f"row digits {rows[0]} {rows[1]} (straddling checkerboard)", printed)
        self.assertIn("[reads as English] (2/2 runs agree)", printed)
        self.assertTrue(session.asks_for_ciphertext(prompts[1]))
        board, rows = random_board(random.Random(10), monome=True)
        printed, _ = run_scripted(["1", write(PLAIN, board), "2", "", "2"])
        self.assertIn(f"row digits {rows[0]} {rows[1]} (fits Monome-Dinome)", printed)


class MenuTests(unittest.TestCase):
    def test_found_board_can_be_typed_back(self):
        board, rows = random_board(random.Random(11))
        letters = {board[ch]: ch for ch in set(PLAIN[:60])}                 # some cells are not in use
        self.assertTrue(any(code not in letters for code in board.values() if len(code) == 1))
        found = cb.board_rows(letters, rows)
        self.assertIn("\n" + PLAIN[:60], run_scripted(["2", write(PLAIN[:60], board), "", found, ""])[0])

    def test_what_the_solver_shows(self):
        """The answers reach solve(), and the agreement and the warning are right."""
        digits, calls = write(PLAIN[:60], random_board(random.Random(12), monome=True)[0]), []
        plain = [PLAIN[:60], PLAIN[:60], "X" * 60]

        def solve(*args, **kwargs):
            calls.append(args)
            return [(200.0 - i, "45", text, {}) for i, text in enumerate(plain)]
        with mock.patch.object(cb, "solve", solve), mock.patch.object(native, "require"):
            printed, _ = run_scripted(["", digits, "2", "5", "3"])
            self.assertEqual(calls, [(digits, True, 5, 3)])
            self.assertIn("(2/3 runs agree)", printed)
            self.assertIn("Under 80 letters", printed)
            plain = [PLAIN[:90]]
            self.assertNotIn("Under 80 letters", run_scripted(["", digits, "", "", ""])[0])

    def test_known_board(self):
        printed, prompts = run_scripted(["2", WIKIPEDIA[1], "", "", ""])
        self.assertIn(WIKIPEDIA[0], printed)
        self.assertTrue(session.asks_for_ciphertext(prompts[1]))
        printed, prompts = run_scripted(["3", "attack at dawn", "1", "", ""])
        self.assertIn(WIKIPEDIA[1], printed)
        self.assertFalse(session.asks_for_ciphertext(prompts[1]))
        self.assertIn(ACA[1], run_scripted(["3", ACA[0], "2", "", "", ""])[0])
        self.assertIn(ACA[0], run_scripted(["2", ACA[1], "2", "", "", ""])[0])

    def test_bad_input(self):
        for answers, message in ((["", "HELLO WORLD"], "digits only"),
                                 (["", "12345"], "at least 60 digits"),
                                 (["", ""], "at least 60 digits"),
                                 (["", "1" * 70, ""], "No pair of row digits"),
                                 (["2", "ABC", "", "", ""], "digits only"),
                                 (["2", "123", "", "ABC", ""], "Not a usable board"),
                                 (["2", "123", "2", "", "123", ""], "Not a usable board"),
                                 (["3", "ROOM 7", "", "", ""], "the board has no 7"),
                                 (["3", "!", "", "", ""], "The text has no letters"),
                                 (["2", "", "", "", ""], "The text has no digits")):
            with self.subTest(answers=answers):
                self.assertIn(message, run_scripted(answers)[0])


if __name__ == "__main__":
    unittest.main()
