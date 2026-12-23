"""Nihilist substitution: encryption, decryption with a known key, and an
attack without the key.

Every letter of the plaintext and of a repeating key becomes the two digits of
its row and column (1-5) in one keyed 5x5 square (J = I), and the two numbers
are added: 22-110. The American Cryptogram Association writes 100-110 as
00-10; Wikipedia's example keeps three digits. Both are read.

Without the key: the digits add without mixing (a units digit 0 can only be
5 + 5), so every sum gives its row sum and its column sum, 2-10 each. The
numbers of one key letter must all lie within a span of five rows and five
columns, which rules out most periods and most key letters (measured on 180
texts of 60-300 letters, keys of 5, 8 and 12 letters, periods 1-20: in 179 only
the period and its multiples were left).
Of the key coordinates still allowed, the ones that make the columns agree best
(index of coincidence over the 25 cells) are kept, subtracted, and what
remains is a simple substitution of 25 cells, solved by the engine of tool 13
(native/substitution.c). Its solution then rechecks every key coordinate.
"""
import itertools
import random
import re
import time

from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner, option
from two_square import ALPHABETS, ask_number, letters_of, make_square, run_pool, show_squares, verdict

ALPHABET = ALPHABETS["J"]
STEPS = 200_000            # annealing steps of one substitution run
RUNS = 4                   # runs per period
ALIGNMENTS = 4             # key alignments kept per period
MAX_PERIOD = 20
MIN_LETTERS = 40
# every sum of two coordinates -> (row sum, column sum), 0-8 each (coordinates counted from 0)
SUMS = {10 * (r + 2) + c + 2: (r, c) for r in range(9) for c in range(9)}


def coordinates(letters, square):
    """The (row, column) of every letter, counted from 0."""
    return [divmod(square.index(ch), 5) for ch in letters]


def read_numbers(text):
    """The sums (22-110) of a ciphertext: numbers separated by anything, or digits in a row or in
    groups of another length. ACA's 00-10 become 100-110. Raises ValueError when they are not sums of
    two coordinates. Digits in a row have at most one reading: no sum ends in 1, so a text cut in
    pairs has its 1s in the odd places, but the second of two three-digit sums starts in an even one."""
    tokens = re.findall(r"[0-9]+", text)
    if not tokens:
        raise ValueError("There are no numbers in the text.")
    values = [_value(token) for token in tokens]
    if None not in values and any(len(token) > 1 for token in tokens):
        return values
    digits = "".join(tokens)
    cut = _cut(digits, r"[0-9]{2}") or _cut(digits, r"1[0-9]{2}|[2-9][0-9]")
    if cut:
        return cut
    bad = next((token for token, value in zip(tokens, values) if value is None), tokens[0])
    raise ValueError(f"{bad[:12]} is not a sum of two coordinates 11-55 (22-110, or 00-10 for 100-110), "
                     "and the digits in a row cannot be cut into such sums.")


def _value(token):
    """The sum a number stands for, or None."""
    value = int(token) if len(token) < 3 or (len(token) == 3 and token[0] in "01") else 0
    if len(token) < 3 and value <= 10:
        value += 100
    return value if value in SUMS else None


def _cut(digits, pattern):
    """A run of digits cut into sums, or None: in pairs (ACA), or with 100-110 as three digits."""
    pieces = re.findall(pattern, digits)
    values = [_value(piece) for piece in pieces]
    return values if "".join(pieces) == digits and None not in values else None


def read_key(text, square):
    """The key's coordinates: from letters of the square, or from coordinates such as 15 33 44."""
    if re.search(r"[0-9]", text):
        pairs = re.findall(r"[0-9]+", text)
        if not all(re.fullmatch(r"[1-5]{2}", pair) for pair in pairs):
            raise ValueError("Key coordinates are two digits from 1 to 5, such as 15 33 44.")
        return [(int(pair[0]) - 1, int(pair[1]) - 1) for pair in pairs]
    key = coordinates(letters_of(text), square)
    if not key:
        raise ValueError("The key needs at least one letter.")
    return key


def encrypt(plaintext, square, key, three_digits=False):
    """The sums as text; 100-110 are written 00-10 unless ``three_digits``."""
    sums = (10 * (r + k + 2) + c + d + 2
            for (r, c), (k, d) in zip(coordinates(letters_of(plaintext), square), itertools.cycle(key)))
    return " ".join(str(value) if three_digits else f"{value % 100:02d}" for value in sums)


def subtract(numbers, key):
    """The cell (0-24) of every plaintext letter. Raises ValueError where the key does not fit."""
    cells = []
    for i, (number, (k, d)) in enumerate(zip(numbers, itertools.cycle(key)), start=1):
        row, column = SUMS[number][0] - k, SUMS[number][1] - d
        if not (0 <= row < 5 and 0 <= column < 5):
            raise ValueError(f"The key does not fit: number {i} ({number}) minus its key coordinate {k + 1}{d + 1} "
                             "is not a coordinate 11-55.")
        cells.append(row * 5 + column)
    return cells


def decrypt(ciphertext, square, key):
    return "".join(square[cell] for cell in subtract(read_numbers(ciphertext), key))


# ---------------------------------------------------------------- attack without the key

def key_choices(numbers, period):
    """For every place of the key, the coordinates its numbers allow; None when some place has none."""
    if period > len(numbers):
        return None
    places = []
    for place in range(period):
        sums = [SUMS[number] for number in numbers[place::period]]
        rows, columns = (range(max(0, max(axis) - 4), min(4, min(axis)) + 1) for axis in zip(*sums))
        if not rows or not columns:
            return None
        places.append([(k, d) for k in rows for d in columns])
    return places


def align(numbers, period, rng, keep=ALIGNMENTS, restarts=60):
    """Up to ``keep`` keys of this period, best first by the squared cell counts of all columns
    together (the index of coincidence): from random allowed keys, each place in turn takes its
    best coordinate until none changes. [] when the numbers rule the period out."""
    places = key_choices(numbers, period)
    if places is None:
        return []
    counted = []                                   # per place and allowed coordinate: (cell, count) pairs
    for place, choices in enumerate(places):
        column = numbers[place::period]
        tables = {}
        for k, d in choices:
            cells = [(SUMS[number][0] - k) * 5 + SUMS[number][1] - d for number in column]
            tables[k, d] = [(cell, cells.count(cell)) for cell in set(cells)]
        counted.append(tables)
    found = {}
    for _ in range(restarts if any(len(choices) > 1 for choices in places) else 1):
        key = [rng.choice(choices) for choices in places]
        total = [0] * 25
        for place, choice in enumerate(key):
            for cell, count in counted[place][choice]:
                total[cell] += count
        changed = True
        while changed:
            changed = False
            for place, tables in enumerate(counted):
                if len(tables) == 1:
                    continue
                for cell, count in tables[key[place]]:
                    total[cell] -= count
                gain = {choice: sum(count * (2 * total[cell] + count) for cell, count in table)
                        for choice, table in tables.items()}
                best = max(gain, key=gain.get)
                if gain[best] > gain[key[place]]:
                    key[place], changed = best, True
                for cell, count in tables[key[place]]:
                    total[cell] += count
        # moving the whole square and key by a row or column gives the same text: keep one of them
        relative = tuple((k - key[0][0], d - key[0][1]) for k, d in key)
        found[relative] = (sum(count * count for count in total), key)
    return [key for _, key in sorted(found.values(), reverse=True)[:keep]]


def shortest(key):
    """The key without repetition (a multiple of the period repeats it)."""
    return next(key[:p] for p in range(1, len(key) + 1) if key == key[:p] * (len(key) // p))


def solve(numbers, period, steps=STEPS, seed=None):
    """One run for one period: align the columns, then anneal the 25-cell substitution of each
    alignment in C and recheck every key coordinate with the solution's fitness. Returns
    (fitness, period, key coordinates, square, plaintext) of the best alignment, or None when the
    numbers rule the period out. The square has the letters of cells the text never uses in lower
    case (in alphabetical order, not solved); the period is the key's shortest one."""
    from native import substitution
    from ngram_scoring import default_ngram_path, load_ngram_scores
    model = load_ngram_scores(default_ngram_path())
    rng = random.Random(seed)
    places = key_choices(numbers, period)
    chunk = max(500, min(50_000, 5_000_000 // len(numbers)))      # short C calls, so that Ctrl+C is answered

    def cipher_of(key):
        return substitution.make_cipher(subtract(numbers, key), 25, [len(numbers)], model)

    best = None
    for key in align(numbers, period, rng):
        cipher, reached = cipher_of(key), 0

        def report(step, *_):
            nonlocal reached
            reached = step
        score, letters = substitution.anneal(cipher, rng.sample(range(26), 26), steps, seed=rng.getrandbits(64),
                                             report=report, chunk=chunk)
        improved = True
        while improved:                    # the solved letters show a wrong key coordinate
            improved = False
            for place, choices in enumerate(places):
                for choice in choices:
                    trial = key[:place] + [choice] + key[place + 1:]
                    if choice != key[place] and substitution.score(cipher_of(trial), letters)[0] > score:
                        cipher = cipher_of(trial)
                        score, letters = substitution.anneal(cipher, letters, 1, 0.1, 0.1, rng.getrandbits(64))
                        key, improved = trial, True
        score, letters = _without_j(substitution, cipher, letters)
        if best is None or score > best[0]:
            best = score, key, letters
        if reached < steps:                # Ctrl+C: the other alignments are left out
            break
    if best is None:
        return None
    score, key, letters = best
    cells = subtract(numbers, key)
    spare = iter(sorted(set(ALPHABET) - {chr(65 + letters[cell]) for cell in cells}))
    square = "".join(chr(65 + letters[cell]) if cell in cells else next(spare).lower() for cell in range(25))
    key = shortest(key)
    return score, len(key), key, square, "".join(square[cell] for cell in cells)


def _without_j(substitution, cipher, letters):
    """(fitness, key) with J, which the square does not have, moved off the cells: the engine's
    keys have 26 letters. J trades places with the unused letter that fits best."""
    used = set(cipher._keep[0])          # not cipher.cipher: ctypes cuts that at the first cell 0
    if letters.index(9) not in used:
        return substitution.score(cipher, letters)[0], letters
    options = []
    for slot in set(range(26)) - used:
        trial = list(letters)
        trial[letters.index(9)], trial[slot] = letters[slot], 9
        options.append((substitution.score(cipher, trial)[0], trial))
    return max(options)


def solve_job(job):
    return solve(*job)


def run_parallel(numbers, periods=None, steps=STEPS, runs=RUNS, seed=None):
    """``runs`` runs for every period the numbers allow; the solve() results, best first
    (the shorter period first when two are equal)."""
    rng = random.Random(seed)
    periods = periods or range(1, MAX_PERIOD + 1)
    allowed = [period for period in periods if key_choices(numbers, period)]
    results = run_pool(solve_job, [(numbers, period, steps, rng.randrange(2 ** 32))
                                   for _ in range(runs) for period in allowed])
    return sorted(results, key=lambda r: (-r[0], r[1]))


# ---------------------------------------------------------------- menu

def written(key):
    """Key coordinates as 11-55."""
    return " ".join(f"{k + 1}{d + 1}" for k, d in key)


def _solve_menu(text):
    numbers = read_numbers(text)
    print(f"{GREY}{len(numbers)} numbers read.{RESET}")
    if len(numbers) < MIN_LETTERS:
        print(f"{RED}The attack needs at least {MIN_LETTERS} numbers.{RESET}")
        return
    if len(numbers) < 100:
        print(f"{YELLOW}Under 100 numbers a wrong solution can also be judged to read as English: trust only a "
              f"plaintext that makes sense.{RESET}")
    limit = len(numbers) // 2
    answer = input(f"Periods, e.g. 7 or 3-12 (Enter = {YELLOW}1-{min(MAX_PERIOD, limit)}{RESET}): ").strip()
    match = re.fullmatch(r"([0-9]+)(?:\s*-\s*([0-9]+))?", answer or f"1-{min(MAX_PERIOD, limit)}")
    low, high = (int(match[1]), int(match[2] or match[1])) if match else (0, 0)
    if not 1 <= low <= high <= limit:
        raise ValueError(f"Enter a period from 1 to {limit}, or a range such as 3-12.")
    allowed = [period for period in range(low, high + 1) if key_choices(numbers, period)]
    if not allowed:
        print(f"{YELLOW}The numbers rule out every period from {low} to {high}: in each, some key letter would need "
              f"numbers more than five rows or columns apart. Not a Nihilist substitution, or a longer key.{RESET}")
        return
    print(f"Periods the numbers allow: {CYAN}{', '.join(map(str, allowed))}{RESET}")
    steps = ask_number("Annealing steps per run", STEPS)
    runs = ask_number("Independent runs per period", RUNS, 1, 10_000)
    started = time.time()
    results = run_parallel(numbers, allowed, steps, runs)
    if not results:
        return
    print(f"{GREEN}Done in {time.time() - started:.0f} s.{RESET}")
    best = results[0]
    print(f"\n{BOLD}Best fitness of each period{RESET} {GREY}(a multiple that repeats a shorter key counts as that "
          f"period){RESET}")
    periods = {}
    for result in results:                 # best first: the first result of a period is its best
        periods.setdefault(result[1], result)
    for fitness, period, _, _, plain in list(periods.values())[:5]:
        own = [r for r in results if r[1] == period]
        print(f"   period {period}: {fitness:.1f} {verdict(fitness, len(plain))} "
              f"({sum(r[4] == plain for r in own)}/{len(own)} runs agree)")
    _, period, key, square, plain = best
    print(f"\nKey: {CYAN}{''.join(square[k * 5 + d] for k, d in key)}{RESET} = {written(key)}")
    show_squares(square)
    print(f"Square: {CYAN}{square}{RESET}")
    if square != square.upper():
        print(f"{GREY}Lower case: cells the text never uses, filled in alphabetical order.{RESET}")
    print(f"Plaintext:\n{plain}")


def _key_menu(text, decrypting):
    import cipher_profile as cp
    from ngram_scoring import text_to_codes
    square = make_square(input("Square: keyword or all 25 letters: "))
    show_squares(square)
    if decrypting:
        key = read_key(input("Key: a word, or coordinates such as 15 33 44: "), square)
        plain = decrypt(text, square, key)
        print(f"Plaintext {verdict(cp.fitness_function()(text_to_codes(plain)), len(plain))}\n{plain}")
        return
    if not letters_of(text):
        raise ValueError("There are no letters to encrypt.")
    key = read_key(input("Key: a word, or coordinates such as 15 33 44: "), square)
    three = input("Write 100-110 as 00-10 (Enter, ACA) or with three digits (3): ").strip() == "3"
    print(f"Ciphertext:\n{encrypt(text, square, key, three)}")


def run():
    banner("Nihilist Substitution", "Square coordinates of text and key, added")
    option(1, "Solve without the key", "(Enter)")
    option(2, "Decrypt with a known square and key")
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
