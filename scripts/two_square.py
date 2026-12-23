"""Two-Square (double Playfair) cipher: encryption and decryption with two
keyword squares, or a keyless attack that anneals both squares in C
(native/digraphic.c), with several independent runs in parallel processes.

The first letter of a plaintext pair is found in square 1, the second in
square 2, and the two letters at the other corners of their rectangle replace
them. The squares stand side by side (horizontal: square 1 left) or one above
the other (vertical: square 1 on top), and the two ciphertext letters are
written in one order or the other, which gives the four FORMS. Horizontal as
in the American Cryptogram Association's example (right square's letter
first), vertical as in Wikipedia's (top square's letter first).

A pair in one row (horizontal) or in one column (vertical) stays as it is:
about one pair in five shows its own two letters, reversed or not. Reversed or
not is what a search can tell: a horizontal cipher is also a vertical one with
both squares turned on their diagonal and the ciphertext letters in the other
order, so the keyless attack tries two readings, not four, and only the
alphabetical order of a keyword square shows which of the two forms was used.
"""
import itertools
import random
import time
import unicodedata

from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner, option

ALPHABETS = {"J": "ABCDEFGHIKLMNOPQRSTUVWXYZ",     # J is written as I
             "Q": "ABCDEFGHIJKLMNOPRSTUVWXYZ"}     # no Q
# form: (horizontal, square 2's letter comes first in the ciphertext, label)
FORMS = {
    1: (True, True, "horizontal, right square's letter first (ACA)"),
    2: (True, False, "horizontal, left square's letter first"),
    3: (False, False, "vertical, top square's letter first (Wikipedia)"),
    4: (False, True, "vertical, bottom square's letter first"),
}
READINGS = {False: (3, 2), True: (4, 1)}           # square 2's letter first? -> the two forms no search can tell apart
STEPS, RUNS = 1_000_000, 16
# From 100 letters a failed search was judged 'partly English' (15 of 15); at 80 letters 2 of 8
# failed searches, and at 60 all 8, were judged to read as English.
MIN_LETTERS = 100
# Letters standing in alphabetical order at the end of both squares together, from which they count as
# keyword squares. Measured: 90 pairs of random squares 10-15, 48 pairs of keyword squares 23-39.
KEYWORD_ORDER = 20


def letters_of(text, missing="J"):
    """The letters A-Z of ``text`` (accents removed) in the 25-letter alphabet without ``missing``."""
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text).upper() if "A" <= ch <= "Z")
    if missing == "J":
        return text.replace("J", "I")
    if "Q" in text:
        raise ValueError("The alphabet without Q cannot hold the letter Q: respell the text, or use J = I.")
    return text


def make_square(keyword, missing="J"):
    """The keyword's distinct letters, then the rest of the alphabet, row by row."""
    return "".join(dict.fromkeys(letters_of(keyword, missing) + ALPHABETS[missing]))


def _corners(a, b, square1, square2, horizontal):
    """The rectangle's other corners: (letter of square 1, letter of square 2). Its own inverse."""
    (row_a, col_a), (row_b, col_b) = divmod(square1.index(a), 5), divmod(square2.index(b), 5)
    if horizontal:
        return square1[row_b * 5 + col_a], square2[row_a * 5 + col_b]
    return square1[row_a * 5 + col_b], square2[row_b * 5 + col_a]


def encrypt(plaintext, square1, square2, form=1, missing="J"):
    """An odd last letter is paired with X."""
    horizontal, second_first, _ = FORMS[form]
    text = letters_of(plaintext, missing)
    text += "X" * (len(text) % 2)
    pairs = (_corners(a, b, square1, square2, horizontal) for a, b in zip(text[::2], text[1::2]))
    return "".join(y + x if second_first else x + y for x, y in pairs)


def decrypt(ciphertext, square1, square2, form=1, missing="J"):
    """An odd last letter cannot be read and is left out."""
    horizontal, second_first, _ = FORMS[form]
    text = letters_of(ciphertext, missing)
    pairs = zip(text[::2], text[1::2])
    return "".join("".join(_corners(*(pair[::-1] if second_first else pair), square1, square2, horizontal))
                   for pair in pairs)


# ---------------------------------------------------------------- keyless attack (C)

def missing_letter(ciphertext):
    """'J' or 'Q': the letter the squares leave out, from the ciphertext (J = I when both are absent)."""
    text = ciphertext.upper()
    if "J" in text and "Q" in text:
        raise ValueError("The text has both J and Q: a Two-Square cipher has only 25 letters.")
    return "Q" if "J" in text else "J"


def solve(ciphertext, second_first=False, iterations=STEPS, seed=None):
    """One annealing run in C over both squares, read as a vertical cipher (swap
    two cells of one square per move; cooling 3 -> 0.1; then a polish over all
    600 single swaps). ``second_first``: the reading (READINGS). Returns
    (fitness, second_first, square 1, square 2, plaintext)."""
    from native import digraphic
    from ngram_scoring import default_ngram_path, load_ngram_scores
    rng = random.Random(seed)
    missing = missing_letter(ciphertext)
    alphabet = ALPHABETS[missing]
    text = letters_of(ciphertext, missing)
    pairs = [text[i:i + 2][::-1 if second_first else 1] for i in range(0, len(text) - 1, 2)]
    # the session language's default model and the weight of cipher_profile.fitness_function();
    # worker processes inherit the session language (CCT_LANGUAGE)
    cipher = digraphic.make_cipher(digraphic.TWOSQUARE, [alphabet.index(ch) for ch in "".join(pairs)], 25,
                                   bytes(ord(ch) - 65 for ch in alphabet), load_ngram_scores(default_ngram_path()))
    # chunks of at most about 0.2 s, so that Ctrl+C is answered
    fitness, squares = digraphic.anneal(cipher, [rng.sample(range(25), 25) for _ in range(2)], iterations, 3.0, 0.1,
                                        rng.getrandbits(64), chunk=max(500, min(50_000, 5_000_000 // len(text))))
    _, plain = digraphic.score(cipher, squares)
    square1, square2, plain = ("".join(alphabet[x] for x in codes) for codes in (*squares, plain))
    return fitness, second_first, square1, square2, plain


def solve_job(job):
    return solve(*job)


def run_pool(function, jobs):
    """compute.run_jobs with a progress line, for results that start with the fitness."""
    import compute
    import native
    native.require()

    def show(results):
        print(f"  run {len(results)}/{len(jobs)} | best fitness {max(r[0] for r in results):.1f}", end="\r")
    found = compute.run_jobs(function, jobs, show)
    print()
    return found


def run_parallel(ciphertext, readings=(False, True), iterations=STEPS, runs=RUNS, seed=None):
    """``runs`` independent runs for every reading; the solve() results, best first."""
    rng = random.Random(seed)
    jobs = [(ciphertext, reading, iterations, rng.randrange(2 ** 32)) for _ in range(runs) for reading in readings]
    return sorted(run_pool(solve_job, jobs), reverse=True)


def _tail(square, order, used):
    """How many letters, from the last one back, stand in alphabetical order when the cells are
    read in ``order``; letters the text never uses are skipped."""
    count, after = 0, "["              # '[' follows Z
    for cell in reversed(order):
        letter = square[cell]
        if letter in used:
            if letter > after:
                break
            count, after = count + 1, letter
    return count


def _keyword_orders(horizontal):
    """Every arrangement of two solved squares that decrypts the same: pairs of lists of cell orders,
    one list per square. The search reads every form as vertical, where the columns move in both
    squares at once and the rows in each alone; a horizontal cipher is that turned on its diagonal."""
    orders = list(itertools.permutations(range(5)))
    for shared in orders:
        if horizontal:                 # the search's columns are the rows of these squares
            yield [[row * 5 + column for column in shared for row in rows] for rows in orders]
        else:
            yield [[row * 5 + column for row in rows for column in shared] for rows in orders]


def keyword_form(result, ciphertext):
    """The solve() result as keyword squares: (form, square 1, square 2, letters in alphabetical
    order at the end of both squares), for the arrangement with the most such letters. The same
    text comes from 120 ** 3 arrangements in either of two forms; a keyword square ends in the rest
    of the alphabet, which picks one. Letters the text never uses are in lower case."""
    _, second_first, square1, square2, plain = result
    text = letters_of(ciphertext, missing_letter(ciphertext))
    used = [set(plain[k::2]) | set(text[k ^ second_first:len(plain):2]) for k in (0, 1)]
    best = None
    for form, horizontal in zip(READINGS[second_first], (False, True)):
        for orders in _keyword_orders(horizontal):
            tails = [max((_tail(square, order, seen), order) for order in orders)
                     for square, seen in zip((square1, square2), used)]
            total = tails[0][0] + tails[1][0]
            if best is None or total > best[0]:
                best = total, form, [order for _, order in tails]
    total, form, orders = best
    squares = []
    for square, order, seen in zip((square1, square2), orders, used):
        spare = iter(sorted(set(square) - seen))
        squares.append("".join(square[cell] if square[cell] in seen else next(spare).lower() for cell in order))
    return form, *squares, total


# ---------------------------------------------------------------- menu

def ask_number(prompt, default, low=1, high=10 ** 9):
    """A whole number from the user; Enter = default."""
    while True:
        answer = input(f"{prompt} (Enter = {YELLOW}{default:,}{RESET}): ").strip().replace(",", "")
        if not answer:
            return default
        if answer.isdecimal() and low <= int(answer) <= high:
            return int(answer)
        print(f"{RED}Enter a whole number from {low:,} to {high:,}.{RESET}")


def verdict(fitness, letters):
    """'[reads as English]' and so on, coloured; '' for a text too short to judge."""
    import cipher_profile as cp
    if letters < cp.MIN_LETTERS:
        return ""
    words = cp.judge(fitness, cp.references(letters))
    colour = GREEN if words.startswith("reads") else YELLOW if words.startswith("partly") else GREY
    return f"{colour}[{words}]{RESET}"


def show_squares(*squares):
    for row in range(0, 25, 5):
        print("   " + "      ".join(" ".join(square[row:row + 5]) for square in squares))


def _show_solution(results, ciphertext, chosen=0):
    """``chosen``: the form the user asked for (0 = any)."""
    print(f"\n{BOLD}Fit of each reading{RESET}")
    for second_first, forms in READINGS.items():
        own = [r for r in results if r[1] == second_first]
        if own:
            print(f"   forms {forms[0]} and {forms[1]}: fitness {own[0][0]:.1f} {verdict(own[0][0], len(own[0][4]))} "
                  f"({sum(r[4] == own[0][4] for r in own)}/{len(own)} runs agree)")
    best = results[0]
    form, square1, square2, tail = keyword_form(best, ciphertext)
    if tail >= KEYWORD_ORDER:
        print(f"\nForm {form}: {FORMS[form][2]} {GREY}(the squares end in alphabetical order, as keyword squares do)"
              f"{RESET}")
    else:
        form = chosen or READINGS[best[1]][0]
        print(f"\nForms {READINGS[best[1]][0]} and {READINGS[best[1]][1]} fit equally well, and the rows and columns "
              f"have no known order.\nOne arrangement that decrypts the text, for form {form} ({FORMS[form][2]}):")
        square1, square2 = best[2:4]
        if FORMS[form][0]:                 # the search reads every form as vertical: turn the squares on their diagonal
            square1, square2 = ("".join(square[k::5] for k in range(5)) for square in (square1, square2))
    show_squares(square1, square2)
    print(f"Square 1: {CYAN}{square1}{RESET}\nSquare 2: {CYAN}{square2}{RESET}\nPlaintext:\n{best[4]}")


def _solve_menu(text):
    letters = letters_of(text, missing_letter(text))
    if len(letters) < MIN_LETTERS:
        print(f"{RED}The attack needs at least {MIN_LETTERS} letters; this text has {len(letters)}.{RESET}")
        return
    if len(letters) % 2:
        print(f"{YELLOW}The text has an odd number of letters: the last one is left out.{RESET}")
    for number, (_, _, label) in FORMS.items():
        option(number, label)
    form = ask_number("Form (0 = try all)", 0, 0, 4)
    readings = [reading for reading, forms in READINGS.items() if not form or form in forms]
    if len(letters) < 300:
        print(f"{GREY}A short text needs more steps (200 letters: 1,000,000 steps in 16 runs solved 2 of 8 planted "
              f"texts,\n4,000,000 steps in 8 runs 4 of 8).{RESET}")
    steps = ask_number("Annealing steps per run", STEPS)
    runs = ask_number("Independent runs per reading", RUNS, 1, 10_000)
    started = time.time()
    results = run_parallel(text, readings, steps, runs)
    if not results:
        return
    print(f"{GREEN}Done in {time.time() - started:.0f} s.{RESET}")
    _show_solution(results, text, form)


def _key_menu(text, decrypting):
    import cipher_profile as cp
    from ngram_scoring import text_to_codes
    answer = input("Alphabet: Enter = J written as I, Q = without Q: ").strip().upper()
    if answer not in ("", "J", "Q"):
        raise ValueError("Answer Q for the alphabet without Q, or press Enter for J = I.")
    missing = answer or "J"
    letters = letters_of(text, missing)
    if len(letters) < 2:
        raise ValueError("The text needs at least two letters.")
    square1 = make_square(input("Square 1 (left or top), keyword or all 25 letters: "), missing)
    square2 = make_square(input("Square 2 (right or bottom), keyword or all 25 letters: "), missing)
    show_squares(square1, square2)
    for number, (_, _, label) in FORMS.items():
        option(number, label)
    if not decrypting:
        form = ask_number("Form", 1, 1, 4)
        print(f"Ciphertext:\n{encrypt(text, square1, square2, form, missing)}")
        return
    if len(letters) % 2:
        print(f"{YELLOW}The text has an odd number of letters: the last one is left out.{RESET}")
    form = ask_number("Form (0 = the one that reads best)", 0, 0, 4)
    fitness = cp.fitness_function()
    plains = {number: decrypt(text, square1, square2, number, missing) for number in ([form] if form else FORMS)}
    scores = {number: fitness(text_to_codes(plain)) for number, plain in plains.items()}
    best = max(scores, key=scores.get)
    print(f"Form {best}, {FORMS[best][2]} {verdict(scores[best], len(plains[best]))}\nPlaintext:\n{plains[best]}")


def run():
    banner("Two-Square Cipher", "Two 5x5 squares, side by side or one above the other")
    option(1, "Solve without the key", "(Enter)")
    option(2, "Decrypt with known squares")
    option(3, "Encrypt")
    mode = input(">> ").strip() or "1"
    if mode not in ("1", "2", "3"):
        print(f"{RED}Choose 1, 2 or 3.{RESET}")
        return
    text = input("Enter plaintext: " if mode == "3" else "Enter ciphertext: ")
    try:
        if mode == "1":
            _solve_menu(text)
        else:
            _key_menu(text, mode == "2")
    except ValueError as error:
        print(f"{RED}{error}{RESET}")


if __name__ == "__main__":
    run()
