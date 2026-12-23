"""Straddling checkerboard and Monome-Dinome: letters written as one digit or
two. The board has a top row whose letters are written with their column digit
alone, and two more rows whose letters take that row's digit first.

* Straddling checkerboard: ten columns. The top row leaves two columns blank,
  and the digits of those columns are the row digits: 8 + 10 + 10 = 28 symbols,
  the 26 letters and two signs ('.' and '/' here).
* Monome-Dinome (ACA): the two row digits are not used as columns, which leaves
  8 columns and 24 letters; J is written as I and Z as Y.

A digit string can be cut into symbols as soon as the two row digits are known,
so the keyless attack ranks the 45 pairs (see ``readings``), solves the simple
substitution of the best ones with the engine of tool 13 (native/substitution.c)
and keeps the reading with the best fitness.
"""
import random
from collections import Counter
from itertools import combinations

from compute import run_jobs
from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
BLANK, UNUSED = "_", "?"           # a row digit's column in the top row; a cell without a letter
# Published boards, offered as the defaults of the known-key modes.
STRADDLING_EXAMPLE = "ET_AON_RIS BCDFGHJKLM PQ/UVWXYZ."                # Wikipedia, Straddling checkerboard
MONOME_EXAMPLE = ("NOTARIES BCDFGHKL MPQUVWXY", "18927054", "63")      # ACA, Monome-Dinome
MIN_DIGITS = 60
# Measured (20 planted English texts per length and kind of board): at 40 letters 20 of 40
# best results read as English with under 80% of the letters right; at 60 letters 2, from 80 on none.
SURE_LETTERS = 80
PAIRS, RUNS, STEPS = 12, 4, 100_000
# By is_monome: a short straddling text may happen not to use the cells Monome-Dinome lacks.
KIND_NAMES = {True: "fits Monome-Dinome", False: "straddling checkerboard"}


# ---------------------------------------------------------------- the board

def straddling_board(rows, columns=DIGITS):
    """{symbol: digits} from the three rows of ten cells, '_' = blank. The two
    blanks of the top row give the row digits, in the order of the rows below;
    '?' (or a blank in those rows) is an unused cell."""
    cells = "".join(rows.upper().split())
    if len(cells) != 30 or cells[:10].count(BLANK) != 2:
        raise ValueError("the board needs three rows of ten cells, with two blanks (_) in the top row")
    if sorted(columns) != list(DIGITS):
        raise ValueError("the column digits must be 0-9, each once")
    row_digits = [columns[i] for i in range(10) if cells[i] == BLANK]
    return _board(cells, [""] + row_digits, columns)


def monome_board(letters, columns, row_digits):
    """{symbol: digits} from 24 letters (three rows of eight), the eight column
    digits and the digits of the second and third row."""
    cells = "".join(letters.upper().split())
    if len(cells) != 24:
        raise ValueError("the board needs three rows of eight letters")
    if len(columns) != 8 or len(row_digits) != 2 or sorted(columns + row_digits) != list(DIGITS):
        raise ValueError("the eight column digits and the two row digits must be 0-9, each once")
    board = _board(cells, ["", *row_digits], columns)
    for missing, written_as in ("JI", "ZY"):
        if missing not in board and written_as in board:
            board[missing] = board[written_as]
    return board


def _board(cells, row_digits, columns):
    used = [cell for cell in cells if cell not in (BLANK, UNUSED)]
    twice = sorted({cell for cell in used if used.count(cell) > 1})
    if twice:
        raise ValueError(f"the board has {' '.join(twice)} more than once")
    width = len(columns)
    return {cell: row_digits[i // width] + columns[i % width] for i, cell in enumerate(cells)
            if cell not in (BLANK, UNUSED)}


def encrypt(plaintext, board):
    """The digit string. Spaces and signs the board lacks are left out; a letter
    or digit it lacks raises ValueError."""
    plaintext = plaintext.upper()
    missing = sorted({ch for ch in plaintext if ch.isalnum() and ch not in board})
    if missing:
        raise ValueError(f"the board has no {' '.join(missing)}")
    return "".join(board[ch] for ch in plaintext if ch in board)


def decrypt(ciphertext, board):
    """The plaintext; '?' for digits that are no cell of the board."""
    symbol_of = {}
    for symbol, code in board.items():
        symbol_of.setdefault(code, symbol)           # I before J, Y before Z
    row_digits = {code[0] for code in symbol_of if len(code) == 2}
    return "".join(symbol_of.get(code, "?") for code in split(read_digits(ciphertext), row_digits))


def read_digits(text):
    """The digits of a ciphertext; ValueError when it has letters."""
    if any(ch.isalpha() for ch in text):
        raise ValueError("this cipher is written in digits only, and the text has letters")
    return "".join(ch for ch in text if ch in DIGITS)


def split(digits, row_digits):
    """The digit string cut into one- and two-digit symbols (a row digit left
    over at the end stays alone)."""
    out, i = [], 0
    while i < len(digits):
        size = 2 if digits[i] in row_digits else 1
        out.append(digits[i:i + size])
        i += size
    return out


# ---------------------------------------------------------------- without the key

def readings(digits, monome_only=False):
    """[(row digits, symbols)] for every possible pair, most likely first. A
    pair is impossible when the text ends in the middle of a symbol, when all its
    symbols are the same or, for Monome-Dinome, when a row digit follows a row digit.

    They are ranked by the share of two-digit symbols: a row digit starts every
    two-digit symbol, so the true pair is usually the most frequent one (it
    was among the first 10 of 45 in each of 960 planted texts of 60-300 letters)."""
    found = []
    for pair in combinations(DIGITS, 2):
        symbols = split(digits, pair)
        if len(set(symbols)) < 2 or symbols[-1] in pair or (monome_only and not is_monome(symbols, pair)):
            continue
        found.append((sum(len(s) == 2 for s in symbols) / len(symbols), "".join(pair), symbols))
    found.sort(key=lambda row: -row[0])
    return [(pair, symbols) for _, pair, symbols in found]


def is_monome(symbols, row_digits):
    """True when no row digit is used as a column digit, as in Monome-Dinome."""
    return all(len(s) == 1 or s[1] not in row_digits for s in symbols)


def solve_job(job):
    """One annealing run on one reading: (fitness, row digits, plaintext, {digits: letter}).

    The key is one-to-one, so at most 26 symbols can be letters. A longer text
    that also uses the two signs can have up to 28: the rarest ones are then
    left out ('?'), and no n-gram is scored across them."""
    from native import substitution as sub
    from ngram_scoring import default_ngram_path, load_ngram_scores
    symbols = split(job["digits"], job["pair"])
    code_of = {symbol: code for code, (symbol, _) in enumerate(Counter(symbols).most_common(26))}
    codes, ends = [], []
    for symbol in symbols:
        if symbol in code_of:
            codes.append(code_of[symbol])
        else:
            ends.append(len(codes))
    rng = random.Random(job["seed"])
    # the session language's default model and the weight of cipher_profile.fitness_function();
    # worker processes inherit the session language (CCT_LANGUAGE)
    cipher = sub.make_cipher(codes, len(code_of), ends + [len(codes)], load_ngram_scores(default_ngram_path()))
    fitness, key = sub.anneal(cipher, rng.sample(range(26), 26), job["steps"], 20.0, 2.0,
                              rng.getrandbits(64))
    letters = {symbol: ALPHABET[key[code]] for symbol, code in code_of.items()}
    return fitness, job["pair"], "".join(letters.get(symbol, "?") for symbol in symbols), letters


def solve(ciphertext, monome_only=False, pairs=PAIRS, runs=RUNS, steps=STEPS, seed=None, report=lambda results: None):
    """Ciphertext only: ``runs`` annealing runs on each of the ``pairs`` most
    likely pairs of row digits. Returns [(fitness, row digits, plaintext,
    {digits: letter})], best first ([] when no pair of row digits is possible)."""
    digits = read_digits(ciphertext)
    rng = random.Random(seed)
    # all runs of the most likely pair first, so an interrupted search has them
    jobs = [{"digits": digits, "pair": pair, "steps": steps, "seed": rng.getrandbits(64)}
            for pair, _ in readings(digits, monome_only)[:pairs] for _ in range(runs)]
    return sorted(run_jobs(solve_job, jobs, report), key=lambda r: -r[0]) if jobs else []


def board_rows(letters, row_digits):
    """The board found, laid out as ``straddling_board`` reads it: three rows over
    the columns 0-9, '_' for the row digits and '?' for cells the text does not use."""
    return " ".join("".join(BLANK if not row and column in row_digits else letters.get(row + column, UNUSED)
                            for column in DIGITS) for row in ("", *sorted(row_digits)))


# ---------------------------------------------------------------- menu

def _ask_board():
    """The board typed by the user, or None after a message."""
    monome = input(f"Board: ({YELLOW}1{RESET}) straddling checkerboard [default]  ({YELLOW}2{RESET}) Monome-Dinome: "
                   ).strip() == "2"
    try:
        if monome:
            letters, columns, rows = MONOME_EXAMPLE
            letters = input(f"Letters, three rows of 8 (Enter = {letters}): ").strip() or letters
            columns = input(f"The 8 column digits (Enter = {columns}): ").strip() or columns
            rows = input(f"The 2 row digits (Enter = {rows}): ").strip() or rows
            return monome_board(letters, columns, rows)
        rows = input(f"Board, three rows of 10 with _ at the two row digits\n(Enter = {STRADDLING_EXAMPLE}): ").strip()
        columns = input(f"Column digits from left to right (Enter = {DIGITS}): ").strip()
        return straddling_board(rows or STRADDLING_EXAMPLE, columns or DIGITS)
    except ValueError as error:
        print(f"{RED}Not a usable board: {error}.{RESET}")
        return None


def _number(prompt, default, most):
    answer = input(prompt).strip().replace(",", "")
    if not answer:
        return default
    if answer.isdecimal() and len(answer) <= len(str(most)) and 0 < int(answer) <= most:
        return int(answer)
    print(f"{YELLOW}Not a number from 1 to {most:,}; using {default:,}.{RESET}")
    return default


def _run_solver():
    import time
    import cipher_profile as cp
    import native
    text = input(f"{GREY}Enter ciphertext (digits): {RESET}")
    try:
        digits = read_digits(text)
    except ValueError as error:
        print(f"{RED}Cannot read the ciphertext: {error}.{RESET}")
        return
    if len(digits) < MIN_DIGITS:
        print(f"{RED}Need at least {MIN_DIGITS} digits; the text has {len(digits)}.{RESET}")
        return
    monome_only = input(f"Cipher: ({YELLOW}1{RESET}) either kind [default]  ({YELLOW}2{RESET}) Monome-Dinome only: "
                        ).strip() == "2"
    possible = readings(digits, monome_only)
    if not possible:
        print(f"{RED}No pair of row digits can cut this text into "
              f"{'Monome-Dinome' if monome_only else 'checkerboard'} symbols.{RESET}")
        return
    print(f"{GREY}{len(possible)} of 45 pairs of row digits are possible; most likely: "
          f"{', '.join(pair for pair, _ in possible[:6])}{RESET}")
    pairs = _number(f"Pairs to solve, most likely first (Enter = {PAIRS}): ", PAIRS, 45)
    runs = _number(f"Annealing runs per pair (Enter = {RUNS}): ", RUNS, 10_000)
    native.require()
    total = min(pairs, len(possible)) * runs
    started = time.time()

    def report(results):
        best = max(results, key=lambda r: r[0])
        print(f"  {len(results)}/{total} runs | best: row digits {best[1]}, fitness {best[0]:.1f}", end="\r")
    results = solve(digits, monome_only, pairs, runs, report=report)
    if not results:
        return
    print(f"\n{BOLD}Best results{RESET} {GREY}({time.time() - started:.0f} s){RESET}")
    best_of, sure = {}, False
    for result in results:
        best_of.setdefault(result[1], result)            # the best run of each pair, best first
    for fitness, pair, plain, letters in list(best_of.values())[:3]:
        symbols = split(digits, pair)
        same_pair = [r for r in results if r[1] == pair]
        agreeing = sum(r[2] == plain for r in same_pair)
        verdict = (cp.judge(fitness, cp.references(len(symbols))) if len(symbols) >= cp.MIN_LETTERS
                   else "too short to judge")
        sure = sure or verdict.startswith("reads")
        colour = GREEN if verdict.startswith("reads") else YELLOW if verdict.startswith("partly") else GREY
        print(f"\nrow digits {CYAN}{pair[0]} {pair[1]}{RESET} ({KIND_NAMES[is_monome(symbols, pair)]}) "
              f"fitness {fitness:.1f} {colour}[{verdict}]{RESET} ({agreeing}/{len(same_pair)} runs agree)\n"
              f"board {CYAN}{board_rows(letters, pair)}{RESET}\n{plain}")
    if not sure:
        print(f"\n{GREY}'Partly' is what any digit text gives here (random digits, Morbit, Pollux): only 'reads as' "
              f"counts.{RESET}")
    if len(results[0][2]) < SURE_LETTERS:
        print(f"\n{YELLOW}Under {SURE_LETTERS} letters a wrong board can also read as the language: check the "
              f"sense of the text.{RESET}")


def run():
    banner("Straddling Checkerboard", "Letters as one digit or two; also Monome-Dinome")
    mode = input(f"({YELLOW}1{RESET}) Solve without the key [default]  ({YELLOW}2{RESET}) Decrypt with a known board  "
                 f"({YELLOW}3{RESET}) Encrypt: ").strip()
    if mode not in ("2", "3"):
        _run_solver()
        return
    text = input(f"{GREY}Enter ciphertext (digits): {RESET}" if mode == "2" else f"{GREY}Enter plaintext: {RESET}")
    board = _ask_board()
    if board is None:
        return
    try:
        result = decrypt(text, board) if mode == "2" else encrypt(text, board)
    except ValueError as error:
        print(f"{RED}Cannot {'decrypt' if mode == '2' else 'encrypt'}: {error}.{RESET}")
        return
    if not result:
        print(f"{RED}The text has no {'digits' if mode == '2' else 'letters'}.{RESET}")
        return
    print(f"\n{GREEN}{'Plaintext' if mode == '2' else 'Ciphertext'}:{RESET}\n{result}")


if __name__ == "__main__":
    run()
